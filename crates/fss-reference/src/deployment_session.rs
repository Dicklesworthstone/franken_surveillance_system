#![forbid(unsafe_code)]
//! Durable agent sessions and root-last handoffs over a reference deployment root (AOP-001
//! `session.open`, AOP-012 `handoff`, AOP-002 `session.resume`).
//!
//! **Agent plane only.** Everything this module writes lives under `<root>/agent/`; the authority
//! ledger, the durable effect journal, and the deployment object spool are only read (through
//! [`DeploymentHistory`], exactly as `fss orient` reads them). No evidence, authority, or effect
//! record is ever created, and no affordance is ever executed.
//!
//! **Layout.**
//!
//! ```text
//! <root>/agent/sessions/LOCK           exclusive owner lock, held for one command
//! <root>/agent/sessions/journal.fssj   DurableSessionStore journal (sessions + workspaces)
//! <root>/agent/sessions/ROOT           pinned committed journal root (atomic replace)
//! <root>/agent/publications/           LocalRootPublisher: mission and handoff roots
//! ```
//!
//! Sessions and their immutable workspace revisions are persisted through the existing
//! [`DurableSessionStore`] (the crash-classifying session journal with workspace records).
//! The journal needs an independently pinned root to reopen; the pin is replaced atomically after
//! every commit. A pin that names an earlier committed record of the same journal (a crash
//! between the append and the pin replace) is advanced; any other mismatch (a rollback, a foreign
//! journal, a torn tail) is refused and never repaired here.
//!
//! Mission statements and handoffs are published root-last through [`LocalRootPublisher`]: the
//! record and its children are staged and verified, the root record is renamed into place last,
//! so a crash at any publication cut point leaves the root either absent or complete.
//!
//! **Clock.** Plain path callers use the deployment's evidence clock, preserving deterministic
//! replay. Live owners pass a [`SessionContext`] with explicit [`SessionTimeAuthority`]; leases,
//! handoff lifetimes and admission watermarks then advance even on a quiet deployment. Evidence
//! timestamps and anchors remain those of the original committed evidence.
//!
//! **Anchors.** A session is bound to the orientation anchor token it was opened (or last rebased)
//! at; its workspace revision records that token as the explicit anchor-bound assumption
//! [`ANCHOR_ASSUMPTION_ID`]. A handoff seals the situation as of the session's anchor with the
//! existing sealing code ([`seal_reference_publication_handoff`]). Resume resolves the handoff's
//! token against this deployment's committed history (a foreign or divergent history is refused),
//! compares the situation as of that anchor with the head through the reference meaningful-delta
//! engine, lists every invalidated assumption and anchor-bound fact, and rebases the session and
//! its workspace onto the head through the store's atomic refresh-and-rebase command.

use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use fss_core::{
    AgentSession, AgentSessionParams, AgentView, BudgetVector, CanonicalDecode, CanonicalDecoder,
    CanonicalEncode, CanonicalEncoder, ContentDigest, ContractBasis, ContractError, EffectState,
    HandoffCapsule, HandoffId, LedgerAnchor, MeaningfulDelta, MissionId, ObligationState,
    PrincipalId, SessionCapsule, SessionCapsuleParams, SessionId, TimestampNs,
};
use fss_object::{HostSpoolIo, ObjectManifest, SpoolLimits, SpoolLock};
use fss_publication::{
    LocalPublicationError, LocalPublicationLimits, LocalPublicationReceipt, LocalRootPublisher,
    PublishCutPoint, SlotName,
};

use fss_core::agent_response::SessionTokenLedger;

use crate::ReferenceError;
use crate::agent_follow::{
    AnchorRefusal, AnchorToken, FollowItem, follow_items, resolve_anchor, snapshot_anchor_token,
};
use crate::agent_orient::{
    DeploymentHistory, DeploymentOrientation, DeploymentReadError, DeploymentSnapshot,
    MetadataReadBudget, OrientCaseBrief, OrientClaimBrief, OrientError, OrientFindingBrief,
    OrientLimits, OrientMissionBrief, OrientRequest, OrientSessionBinding, orient_deployment_for,
    orient_deployment_for_session,
};
use crate::agent_session::checkpoint::journal::coordination::investigations::{
    DurableInvestigationError, InvestigationError, InvestigationLimits,
};
use crate::agent_session::checkpoint::journal::workspace::{
    DurableWorkspaceError, JournaledWorkspace,
};
use crate::agent_session::checkpoint::journal::{
    DurableSessionError, DurableSessionLimits, DurableSessionStore, MAX_SESSION_JOURNAL_BYTES,
};
use crate::agent_session::work_claims::{WorkClaimError, WorkClaimLimits};
use crate::agent_session::workspace::{
    WorkspaceError, WorkspaceLimits, WorkspaceRevision, WorkspaceWrite, WorkspaceWriteMode,
};
use crate::agent_session::{ReferenceSessionError, SessionRefresh};
use crate::meaningful_delta::classify_reference_meaningful_delta;
use crate::situation_sections::{
    ReferenceSituationPublication, seal_reference_publication_handoff,
};

/// Exact owner-approved revocation of retained session authority (AOP-010).
pub mod cancellation;
/// Exact retained event H0/H1 reads with atomic session charge and cursor persistence.
pub mod evidence_hydration;
/// Explicit plan-outcome mission enrollment and evidence-derived lifecycle assessments.
pub mod mission;
mod opening_retry;
/// Explicit runtime clock authority, preserving deterministic path-based callers.
pub mod time;
pub use time::{SessionContext, SessionRoot, SessionTimeAuthority, SessionTimeError};
/// Read-only current orientation of an existing admitted session.
pub mod orient;
#[cfg(test)]
mod tests;

/// Durable mission-scoped investigation cases (AOP-006) in the deployment's session journal.
pub mod investigation;

/// Published, witnessed control plans (AOP-007) for the canonical agent effect grammar.
pub mod plan;
mod plan_lock;
pub use plan_lock::{AlertWriterProfile, PlanDeployment};

/// Advisory, evidence-linked feedback proposals (AOP-013); never a policy mutation.
pub mod feedback;
/// Outcome-attributed advisory learning captures from immutable closed plans.
pub mod learning;

/// Bounded work-claim leases over mission cases (FSS-226); coordination only, never authority.
pub mod claims;

/// Immutable shared findings, explicit disagreements, and conflict reports (FSS-227).
pub mod findings;

/// Immutable execution episodes that close terminal plans (AGT-LAYER-009; AOP-007 `close`).
pub mod episode;

/// Session-owned, restart-safe adjacent follow delivery with explicit acknowledgement.
pub mod follow;

/// Exact live admission and case-facing retained-supervision probe semantics.
pub mod probe;
/// Bounded retained-supervision polling, historical source checks and explicit ACK/discard.
pub mod supervision;

/// Experiential operational memory and trauma-guard anti-pattern warning derivation (NS-13).
pub mod trauma_guard;

/// Agent-plane directory under a deployment root; nothing outside it is ever written.
pub const AGENT_DIR: &str = "agent";
/// Session journal directory, relative to the deployment root.
pub const SESSIONS_RELPATH: &str = "agent/sessions";
/// Mission and handoff publication directory, relative to the deployment root.
pub const PUBLICATIONS_RELPATH: &str = "agent/publications";
/// Session journal file name inside [`SESSIONS_RELPATH`].
pub const SESSION_JOURNAL_FILE: &str = "journal.fssj";
/// Pinned committed journal root file name inside [`SESSIONS_RELPATH`].
pub const SESSION_ROOT_PIN_FILE: &str = "ROOT";
/// Owner lock file name inside [`SESSIONS_RELPATH`].
pub const SESSION_LOCK_FILE: &str = "LOCK";
/// Session lease on the deployment evidence clock (seven days).
pub const SESSION_LEASE_NS: i128 = 7 * 24 * 3_600 * 1_000_000_000;
/// Handoff lifetime on the deployment evidence clock (seven days).
pub const HANDOFF_LIFETIME_NS: i128 = 7 * 24 * 3_600 * 1_000_000_000;
/// Agent-plane capabilities a session is negotiated with. None of them is an effect capability:
/// the case grants (`CAP-AGENT-CASE-WRITE-001`, the AOP-006 registry row, and
/// `CAP-AGENT-INVESTIGATE-001`, the grant the case engine admits) write cognition only, and
/// `CAP-AGENT-PLAN-PREPARE-001` compiles and publishes plans; preparing or committing an effect
/// additionally needs the operator's exact approval of that plan, never a session grant;
/// `CAP-AGENT-FEEDBACK-001` appends advisory proposals that never mutate policy;
/// `CAP-AGENT-EXPLAIN-001` admits exact read-only learning inspection for newly opened sessions;
/// query and evidence-hydration grants admit exact retained metadata under durable disclosure
/// charging; they do not grant original-media access or silently upgrade an existing session;
/// `CAP-AGENT-WORK-CLAIM-001` reserves bounded work leases that coordinate cognition only.
pub const SESSION_CAPABILITIES: [&str; 13] = [
    "CAP-AGENT-CASE-WRITE-001",
    "CAP-AGENT-EVIDENCE-HYDRATE-001",
    "CAP-AGENT-EXPLAIN-001",
    "CAP-AGENT-FEEDBACK-001",
    "CAP-AGENT-HANDOFF-READ-001",
    "CAP-AGENT-HANDOFF-WRITE-001",
    "CAP-AGENT-INVESTIGATE-001",
    "CAP-AGENT-PLAN-PREPARE-001",
    "CAP-AGENT-QUERY-001",
    "CAP-AGENT-SESSION-READ-001",
    "CAP-AGENT-SESSION-WRITE-001",
    "CAP-AGENT-SITUATION-READ-001",
    "CAP-AGENT-WORK-CLAIM-001",
];
/// Privacy scope of every session (the only privacy class fss-core uses).
pub const SESSION_PRIVACY_SCOPE: &str = "private:property";
/// Statement identity of the workspace assumption naming the anchor token a session is bound to.
pub const ANCHOR_ASSUMPTION_ID: &str = "assumption:anchor-current";
/// Largest admitted mission statement.
pub const MAX_MISSION_BYTES: usize = 8192;
/// Largest admitted objective.
pub const MAX_OBJECTIVE_BYTES: usize = 4096;
/// Largest admitted handoff note.
pub const MAX_NOTE_BYTES: usize = 4096;
/// Largest admitted session token budget (the `agent_session.v1` bound).
pub const MAX_SESSION_TOKEN_BUDGET: u64 = 1_000_000;

const ANCHOR_ASSUMPTION_TEXT: &str = "The deployment head is the committed position ";
const MISSION_RECORD_DOMAIN: &str = "fss.reference_session_mission.v1";
const HANDOFF_RECORD_DOMAIN: &str = "fss.reference_session_handoff.v1";
const MAX_RECORD_BYTES: usize = 1024 * 1024;
const MAX_RECORD_ITEMS: usize = 4096;
const MAX_PIN_BYTES: usize = 256;

/// Why a session command was refused. Refusals never carry private payload bytes.
#[derive(Debug)]
pub enum DeploymentSessionError {
    /// The runtime refused to supply an authoritative current time.
    Time(SessionTimeError),
    /// The deployment itself could not be read.
    Read(DeploymentReadError),
    /// The situation could not be compiled.
    Orient(OrientError),
    /// Unknown, closed, expired, or another principal's session (deliberately indistinguishable).
    SessionUnknown,
    /// The session or workspace basis no longer admits the request.
    SessionStale(String),
    /// An authorized session view, handoff or resume found an exactly spent grant.
    SessionGrantExhausted,
    /// A valid explicit view allowance exceeds the positive balance at admission.
    SessionViewOverBudget,
    /// No handoff with that identity is published in this deployment.
    HandoffUnknown,
    /// The handoff is tampered, incomplete, expired, unauthorized, or foreign.
    HandoffInvalid(String),
    /// Another command held the session store or initialized it during this request.
    StoreLocked,
    /// The verified session prefix cannot be opened to persist a live clock on read-only storage.
    ClockStorageReadOnly,
    /// An existing session writer lock could not be opened on a read-only filesystem.
    SessionStorageReadOnly,
    /// The agent-session store failed verification; it is never repaired implicitly.
    StoreInvalid(String),
    /// The session was not negotiated with the advisory feedback grant.
    FeedbackDenied,
    /// A feedback proposal is ungrounded, unevidenced, or conflicts with a published one.
    FeedbackRefused(String),
    /// Plan custody could not be revalidated within the command's metadata allowance.
    PlanVerificationBudget,
    /// This session has no visible plan with that identity.
    PlanUnknown,
    /// The published plan is tampered, incomplete, or conflicts with a different plan.
    PlanInvalid(String),
    /// The session was not negotiated with the plan grant.
    PlanDenied,
    /// The plan's effect is not terminal yet (its registered effect-state spelling; `None`: never
    /// prepared), so it cannot be closed.
    PlanOpen(Option<&'static str>),
    /// A finding is ungrounded, malformed, or names a finding or case the session cannot see.
    FindingRefused(String),
    /// A finding names a superseded or withdrawn finding (one successor each).
    FindingStale(String),
    /// The coordination engine refused a work-claim command. The command (and any session
    /// watermark change it caused) was committed and pinned before the refusal was returned.
    ClaimRefused(WorkClaimError),
    /// The case engine refused an investigation command. Any session or case watermark change
    /// it caused was committed (and pinned) before the refusal was returned.
    CaseRefused(InvestigationError),
    /// A contract or encoding invariant failed (an internal failure, never a partial answer).
    Internal(String),
}

impl fmt::Display for DeploymentSessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Time(error) => write!(f, "{error}"),
            Self::Read(error) => write!(f, "{error}"),
            Self::Orient(error) => write!(f, "{error}"),
            Self::SessionUnknown => {
                f.write_str("the session is unknown, closed, expired, or held by another principal")
            }
            Self::SessionStale(reason) => write!(f, "session basis is stale: {reason}"),
            Self::SessionGrantExhausted => f.write_str("the session token grant is exhausted"),
            Self::SessionViewOverBudget => {
                f.write_str("the requested view allowance exceeds the remaining session tokens")
            }
            Self::HandoffUnknown => f.write_str("no handoff with that identity is published"),
            Self::HandoffInvalid(reason) => write!(f, "handoff refused: {reason}"),
            Self::StoreLocked => f.write_str(
                "another command held or initialized the agent-session store during this request",
            ),
            Self::ClockStorageReadOnly => {
                f.write_str("the live session clock cannot be recorded on read-only storage")
            }
            Self::SessionStorageReadOnly => {
                f.write_str("the session writer cannot open on read-only storage")
            }
            Self::StoreInvalid(reason) => write!(f, "agent-session store refused: {reason}"),
            Self::FeedbackDenied => f.write_str("the session lacks the advisory feedback grant"),
            Self::FeedbackRefused(reason) => write!(f, "feedback refused: {reason}"),
            Self::PlanVerificationBudget => {
                f.write_str("the plan verification metadata allowance was exhausted")
            }
            Self::PlanUnknown => {
                f.write_str("no verified plan with that identity is available to this session")
            }
            Self::PlanInvalid(reason) => write!(f, "plan refused: {reason}"),
            Self::PlanDenied => f.write_str("the session lacks the plan grant"),
            Self::PlanOpen(None) => {
                f.write_str("the plan's effect was never prepared, so it has no outcome to record")
            }
            Self::PlanOpen(Some(state)) => write!(
                f,
                "the plan's effect is {state}, not terminal: it has no outcome to record yet"
            ),
            Self::CaseRefused(error) => write!(f, "investigation refused: {error}"),
            Self::ClaimRefused(error) => write!(f, "work claim refused: {error}"),
            Self::FindingRefused(reason) => write!(f, "finding refused: {reason}"),
            Self::FindingStale(reason) => write!(f, "finding is stale: {reason}"),
            Self::Internal(reason) => write!(f, "internal failure: {reason}"),
        }
    }
}

impl std::error::Error for DeploymentSessionError {}

const HISTORICAL_AGENT_STATE: &str =
    "restored agent state is historical read-only; use fss-backup agent-inspect";
const MIGRATED_AGENT_STATE: &str = "migrated agent state is historical read-only";
const UNOWNED_AGENT_STATE: &str = "migrated agent custody is incomplete";
const INVALID_FENCE_CUSTODY: &str = "deployment recovery fence custody is invalid";
const INCOMPLETE_RECOVERY: &str = "deployment recovery is incomplete";

impl DeploymentSessionError {
    /// Fixed, display-only guidance for the restoration refusals emitted by the
    /// session preflight. Never copy a path, record name or principal from an
    /// arbitrary store error. This projection conveys no admission or authority.
    #[must_use]
    pub fn restore_guidance(&self) -> Option<&'static str> {
        let Self::StoreInvalid(reason) = self else {
            return None;
        };
        match reason.as_str() {
            HISTORICAL_AGENT_STATE => Some(
                "Restored agent state is historical read-only. With original-read permission, \
                 use fss-backup agent-inspect --root <DIR> --allow-originals.",
            ),
            MIGRATED_AGENT_STATE => Some(
                "Keep copied sessions historical. With original-read permission, use fss backup agent-inspect --root <DIR> --allow-originals. Use a separately commissioned site for new work.",
            ),
            UNOWNED_AGENT_STATE => Some(
                "Keep this migration offline. Preserve its files and the original V1. Do not add locks. Check fss doctor and repeat the approved agent history migration into a fresh directory.",
            ),
            INVALID_FENCE_CUSTODY => Some(
                "Restore custody is unverified. Keep this site offline and compare \
                 fss doctor --json --root <DIR> with the verified backup.",
            ),
            INCOMPLETE_RECOVERY => Some(
                "Recovery is incomplete. Keep this site offline and check \
                 fss doctor --json --root <DIR> before retrying.",
            ),
            _ => None,
        }
    }

    // Only the initial writer open on an already verified read path can make this
    // distinction. An append or pin failure still requires reconciliation.
    fn clock_writer_open(error: DurableSessionError) -> Self {
        match error {
            DurableSessionError::Io(io)
            | DurableSessionError::Journal(fss_ledger::JournalError::Io(io))
                if io.kind() == std::io::ErrorKind::ReadOnlyFilesystem =>
            {
                Self::ClockStorageReadOnly
            }
            other => other.into(),
        }
    }
}

impl From<DeploymentReadError> for DeploymentSessionError {
    fn from(value: DeploymentReadError) -> Self {
        Self::Read(value)
    }
}

impl From<OrientError> for DeploymentSessionError {
    fn from(value: OrientError) -> Self {
        Self::Orient(value)
    }
}

impl From<ContractError> for DeploymentSessionError {
    fn from(value: ContractError) -> Self {
        Self::Internal(format!("contract: {value}"))
    }
}

impl From<ReferenceError> for DeploymentSessionError {
    fn from(value: ReferenceError) -> Self {
        Self::Internal(format!("reference: {value}"))
    }
}

impl From<DurableSessionError> for DeploymentSessionError {
    fn from(value: DurableSessionError) -> Self {
        match value {
            DurableSessionError::Session(ReferenceSessionError::Unavailable) => {
                Self::SessionUnknown
            }
            DurableSessionError::Session(error) => Self::SessionStale(error.to_string()),
            DurableSessionError::WorkClaim(WorkClaimError::Session(
                ReferenceSessionError::Unavailable,
            )) => Self::SessionUnknown,
            DurableSessionError::WorkClaim(error) => Self::ClaimRefused(error),
            other => Self::StoreInvalid(other.to_string()),
        }
    }
}

impl From<DurableWorkspaceError> for DeploymentSessionError {
    fn from(value: DurableWorkspaceError) -> Self {
        match value {
            DurableWorkspaceError::Refused(WorkspaceError::Session(
                ReferenceSessionError::Unavailable,
            )) => Self::SessionUnknown,
            DurableWorkspaceError::Refused(error) => Self::SessionStale(error.to_string()),
            DurableWorkspaceError::Durability(error) => error.into(),
            other => Self::StoreInvalid(other.to_string()),
        }
    }
}

impl From<DurableInvestigationError> for DeploymentSessionError {
    fn from(value: DurableInvestigationError) -> Self {
        match value {
            DurableInvestigationError::Refused(error) => Self::CaseRefused(error),
            DurableInvestigationError::Durability(error) => error.into(),
        }
    }
}

impl From<LocalPublicationError> for DeploymentSessionError {
    fn from(value: LocalPublicationError) -> Self {
        match value {
            LocalPublicationError::Locked { .. } => Self::StoreLocked,
            other => Self::StoreInvalid(format!("publication: {other}")),
        }
    }
}

fn io_failure(context: &str, error: &io::Error) -> DeploymentSessionError {
    DeploymentSessionError::StoreInvalid(format!("{context}: {error}"))
}

fn hex(value: ContentDigest) -> String {
    let text = value.to_text();
    text.split_once(':')
        .map_or(text.clone(), |(_, hex)| hex.to_owned())
}

fn digest_of(domain: &str, parts: impl FnOnce(&mut CanonicalEncoder)) -> ContentDigest {
    let mut encoder = CanonicalEncoder::new();
    encoder.text(domain);
    parts(&mut encoder);
    ContentDigest::sha256(&encoder.finish())
}

/// The evidence-clock time of a snapshot (never negative).
pub(crate) fn evidence_now(snapshot: &DeploymentSnapshot) -> TimestampNs {
    TimestampNs(snapshot.latest_evidence_time.0.max(0))
}

/// Canonical text of one workspace assumption: `<statement id>: <text>`.
fn assumption_entry(statement_id: &str, text: &str) -> String {
    format!("{statement_id}: {text}")
}

/// Splits a workspace assumption into its statement identity and text.
#[must_use]
pub fn split_assumption(entry: &str) -> (&str, &str) {
    entry.split_once(": ").unwrap_or((entry, entry))
}

/// The anchor token a workspace capsule is bound to (its [`ANCHOR_ASSUMPTION_ID`] assumption).
#[must_use]
pub fn capsule_anchor_token(capsule: &SessionCapsule) -> Option<&str> {
    capsule.assumptions.iter().find_map(|entry| {
        entry
            .strip_prefix(ANCHOR_ASSUMPTION_ID)?
            .strip_prefix(": ")?
            .strip_prefix(ANCHOR_ASSUMPTION_TEXT)?
            .strip_suffix('.')
    })
}

fn anchor_assumption(token: &str) -> String {
    assumption_entry(
        ANCHOR_ASSUMPTION_ID,
        &format!("{ANCHOR_ASSUMPTION_TEXT}{token}."),
    )
}

/// Every anchor-bound assumption an orientation rests on: the anchor token itself, then each
/// epistemic debt item of the orientation.
fn orientation_assumptions(orientation: &DeploymentOrientation) -> Vec<String> {
    let mut assumptions = vec![anchor_assumption(&orientation.anchor_token)];
    assumptions.extend(
        orientation
            .epistemic_debt
            .iter()
            .map(|item| assumption_entry(&item.debt_id, &item.assumption)),
    );
    assumptions
}

fn union(old: &[String], new: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut out = old.to_vec();
    for item in new {
        if !out.contains(&item) {
            out.push(item);
        }
    }
    out
}

fn union_digests(
    old: &[ContentDigest],
    new: impl IntoIterator<Item = ContentDigest>,
) -> Vec<ContentDigest> {
    let mut out = old.to_vec();
    for item in new {
        if !out.contains(&item) {
            out.push(item);
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Bounded canonical record helpers.
// ---------------------------------------------------------------------------------------------

fn encode_texts(encoder: &mut CanonicalEncoder, values: &[String]) {
    encoder.u64(values.len() as u64);
    for value in values {
        encoder.text(value);
    }
}

fn decode_texts(decoder: &mut CanonicalDecoder<'_>) -> Result<Vec<String>, ContractError> {
    let count = usize::try_from(decoder.u64()?).map_err(|_| ContractError::CountBoundExceeded)?;
    if count > MAX_RECORD_ITEMS {
        return Err(ContractError::CountBoundExceeded);
    }
    (0..count)
        .map(|_| decoder.text().map(str::to_owned))
        .collect()
}

fn encode_option(encoder: &mut CanonicalEncoder, value: Option<&str>) {
    match value {
        Some(text) => {
            encoder.bool(true);
            encoder.text(text);
        }
        None => encoder.bool(false),
    }
}

fn decode_option(decoder: &mut CanonicalDecoder<'_>) -> Result<Option<String>, ContractError> {
    Ok(if decoder.bool()? {
        Some(decoder.text()?.to_owned())
    } else {
        None
    })
}

// ---------------------------------------------------------------------------------------------
// Mission records.
// ---------------------------------------------------------------------------------------------

/// The durable mission statement a session serves, published root-last under `agent/`.
///
/// A private reference record format (like the session checkpoint), not a replacement for the
/// public `agent_mission.v1` schema: it retains exactly what the operator supplied.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MissionRecord {
    /// Mission identity (derived from the deployment, mission statement, and objective).
    pub mission_id: MissionId,
    /// Session opened for this mission statement.
    pub session_id: SessionId,
    /// Principal that opened the session.
    pub principal: PrincipalId,
    /// Deployment site lineage.
    pub site_lineage: String,
    /// Mission statement, verbatim.
    pub mission: String,
    /// Objective, verbatim.
    pub objective: String,
    /// Anchor token of the orientation the session was opened at.
    pub opening_anchor_token: String,
    /// Registered view the session compiles situations in.
    pub view: AgentView,
    /// Session token budget.
    pub token_budget: u64,
    /// Opening time on the deployment evidence clock.
    pub created_at: TimestampNs,
}

impl MissionRecord {
    /// Canonical record bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut encoder = CanonicalEncoder::new();
        encoder.text(MISSION_RECORD_DOMAIN);
        self.mission_id.encode_canonical(&mut encoder);
        self.session_id.encode_canonical(&mut encoder);
        self.principal.encode_canonical(&mut encoder);
        encoder.text(&self.site_lineage);
        encoder.text(&self.mission);
        encoder.text(&self.objective);
        encoder.text(&self.opening_anchor_token);
        encoder.text(self.view.id());
        encoder.u64(self.token_budget);
        encoder.i128(self.created_at.0);
        encoder.finish()
    }

    /// Content identity of the record: the workspace objective digest.
    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        ContentDigest::sha256(&self.to_bytes())
    }

    /// Exact mission request for a scope-checked canonical orientation.
    fn orientation_brief(&self) -> OrientMissionBrief {
        OrientMissionBrief {
            mission_id: self.mission_id.clone(),
            session_id: self.session_id.clone(),
            principal: self.principal.clone(),
            site_lineage: self.site_lineage.clone(),
            mission: self.mission.clone(),
            objective: self.objective.clone(),
            record_digest: self.digest(),
        }
    }

    /// Decodes exactly canonical record bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ContractError> {
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(ContractError::CountBoundExceeded);
        }
        let mut decoder = CanonicalDecoder::new(bytes);
        if decoder.text()? != MISSION_RECORD_DOMAIN {
            return Err(ContractError::DigestMismatch);
        }
        let record = Self {
            mission_id: MissionId::parse(decoder.text()?)?,
            session_id: SessionId::parse(decoder.text()?)?,
            principal: PrincipalId::parse(decoder.text()?)?,
            site_lineage: decoder.text()?.to_owned(),
            mission: decoder.text()?.to_owned(),
            objective: decoder.text()?.to_owned(),
            opening_anchor_token: decoder.text()?.to_owned(),
            view: AgentView::from_id(decoder.text()?)?,
            token_budget: decoder.u64()?,
            created_at: TimestampNs(decoder.i128()?),
        };
        decoder.ensure_finished()?;
        if record.to_bytes() != bytes {
            return Err(ContractError::DigestMismatch);
        }
        Ok(record)
    }

    fn slot(digest: ContentDigest) -> Result<SlotName, DeploymentSessionError> {
        SlotName::parse(&format!("mission-{}", hex(digest)))
            .map_err(|_| DeploymentSessionError::Internal("mission slot name".to_owned()))
    }
}

// ---------------------------------------------------------------------------------------------
// Handoff records.
// ---------------------------------------------------------------------------------------------

/// A published handoff: the sealed [`HandoffCapsule`] plus everything a resumer needs without
/// conversational context. A private reference record format; its public rendering is
/// `agent_handoff_capsule.v1`.
#[derive(Clone, Debug, PartialEq)]
pub struct HandoffRecord {
    /// The root-closed handoff capsule sealed by [`seal_reference_publication_handoff`].
    pub capsule: HandoffCapsule,
    /// Anchor token of the committed position the handoff was sealed at.
    pub anchor_token: String,
    /// Registered view the situation was compiled in.
    pub view: AgentView,
    /// Decision fingerprint of the sealed situation capsule.
    pub situation_fingerprint: ContentDigest,
    /// Digest of the sealed situation publication.
    pub publication_digest: ContentDigest,
    /// Compression receipt of the sealed publication.
    pub compression_receipt_id: String,
    /// Context continuation of the sealed publication, when one exists.
    pub continuation: Option<String>,
    /// Workspace revision number handed off.
    pub workspace_revision: u64,
    /// Exact digest of that workspace revision.
    pub workspace_digest: ContentDigest,
    /// Session digest at the handoff.
    pub session_digest: ContentDigest,
    /// Session symbol-table generation at the handoff.
    pub symbol_table_generation: u64,
    /// Session token budget.
    pub token_budget: u64,
    /// Content identity of the mission record.
    pub mission_digest: ContentDigest,
    /// Operator note, verbatim.
    pub note: Option<String>,
    /// Workspace assumptions carried (`<statement id>: <text>`).
    pub assumptions: Vec<String>,
    /// Workspace assumptions already invalidated before the handoff (its epistemic debt).
    pub invalidated_assumptions: Vec<String>,
    /// Material unknowns of the situation.
    pub unknowns: Vec<String>,
    /// Open (pending or indeterminate) obligations at the anchor.
    pub obligations: Vec<String>,
    /// Operations whose external outcome is unresolved at the anchor.
    pub indeterminate_effects: Vec<String>,
    /// Operations prepared but not dispatched at the anchor.
    pub prepared_operations: Vec<String>,
    /// Next valid affordances of the situation (listed, never executed).
    pub recommended_affordances: Vec<String>,
    /// Observable changes that invalidate the handoff's situation.
    pub invalidators: Vec<String>,
    /// Privacy policy generation the situation is projected under.
    pub privacy_generation_id: String,
}

impl HandoffRecord {
    /// Canonical record bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, ContractError> {
        let capsule = &self.capsule;
        let mut encoder = CanonicalEncoder::new();
        encoder.text(HANDOFF_RECORD_DOMAIN);
        capsule.handoff_id.encode_canonical(&mut encoder);
        capsule.mission_id.encode_canonical(&mut encoder);
        capsule.source_session_id.encode_canonical(&mut encoder);
        capsule.source_principal_id.encode_canonical(&mut encoder);
        capsule.anchor.encode_canonical(&mut encoder);
        encoder.digest(capsule.situation_capsule_root);
        encoder.u64(capsule.child_roots.len() as u64);
        for child in &capsule.child_roots {
            encoder.digest(*child);
        }
        encoder.digest(capsule.handoff_root);
        encoder.bytes(&capsule.contract_basis.try_canonical_bytes()?);
        encoder.i128(capsule.created_at.0);
        encoder.i128(capsule.expires_at.0);
        encoder.text(&self.anchor_token);
        encoder.text(self.view.id());
        encoder.digest(self.situation_fingerprint);
        encoder.digest(self.publication_digest);
        encoder.text(&self.compression_receipt_id);
        encode_option(&mut encoder, self.continuation.as_deref());
        encoder.u64(self.workspace_revision);
        encoder.digest(self.workspace_digest);
        encoder.digest(self.session_digest);
        encoder.u64(self.symbol_table_generation);
        encoder.u64(self.token_budget);
        encoder.digest(self.mission_digest);
        encode_option(&mut encoder, self.note.as_deref());
        for list in [
            &self.assumptions,
            &self.invalidated_assumptions,
            &self.unknowns,
            &self.obligations,
            &self.indeterminate_effects,
            &self.prepared_operations,
            &self.recommended_affordances,
            &self.invalidators,
        ] {
            encode_texts(&mut encoder, list);
        }
        encoder.text(&self.privacy_generation_id);
        encoder.finish_checked()
    }

    /// Decodes exactly canonical record bytes and verifies the handoff root and graph closure.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ContractError> {
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(ContractError::CountBoundExceeded);
        }
        let mut decoder = CanonicalDecoder::new(bytes);
        if decoder.text()? != HANDOFF_RECORD_DOMAIN {
            return Err(ContractError::DigestMismatch);
        }
        let handoff_id = HandoffId::parse(decoder.text()?)?;
        let mission_id = MissionId::parse(decoder.text()?)?;
        let source_session_id = SessionId::parse(decoder.text()?)?;
        let source_principal_id = PrincipalId::parse(decoder.text()?)?;
        let anchor = LedgerAnchor::decode_canonical(&mut decoder)?;
        let situation_capsule_root = decoder.digest()?;
        let children =
            usize::try_from(decoder.u64()?).map_err(|_| ContractError::CountBoundExceeded)?;
        if children > MAX_RECORD_ITEMS {
            return Err(ContractError::CountBoundExceeded);
        }
        let mut child_roots = BTreeSet::new();
        for _ in 0..children {
            child_roots.insert(decoder.digest()?);
        }
        let handoff_root = decoder.digest()?;
        let contract_basis = ContractBasis::from_canonical_bytes(decoder.bytes()?)?;
        let created_at = TimestampNs(decoder.i128()?);
        let expires_at = TimestampNs(decoder.i128()?);
        let capsule = HandoffCapsule {
            handoff_id,
            mission_id,
            source_session_id,
            source_principal_id,
            anchor,
            situation_capsule_root,
            child_roots,
            handoff_root,
            contract_basis,
            created_at,
            expires_at,
        };
        let anchor_token = decoder.text()?.to_owned();
        let view = AgentView::from_id(decoder.text()?)?;
        let situation_fingerprint = decoder.digest()?;
        let publication_digest = decoder.digest()?;
        let compression_receipt_id = decoder.text()?.to_owned();
        let continuation = decode_option(&mut decoder)?;
        let workspace_revision = decoder.u64()?;
        let workspace_digest = decoder.digest()?;
        let session_digest = decoder.digest()?;
        let symbol_table_generation = decoder.u64()?;
        let token_budget = decoder.u64()?;
        let mission_digest = decoder.digest()?;
        let note = decode_option(&mut decoder)?;
        let assumptions = decode_texts(&mut decoder)?;
        let invalidated_assumptions = decode_texts(&mut decoder)?;
        let unknowns = decode_texts(&mut decoder)?;
        let obligations = decode_texts(&mut decoder)?;
        let indeterminate_effects = decode_texts(&mut decoder)?;
        let prepared_operations = decode_texts(&mut decoder)?;
        let recommended_affordances = decode_texts(&mut decoder)?;
        let invalidators = decode_texts(&mut decoder)?;
        let privacy_generation_id = decoder.text()?.to_owned();
        decoder.ensure_finished()?;
        let record = Self {
            capsule,
            anchor_token,
            view,
            situation_fingerprint,
            publication_digest,
            compression_receipt_id,
            continuation,
            workspace_revision,
            workspace_digest,
            session_digest,
            symbol_table_generation,
            token_budget,
            mission_digest,
            note,
            assumptions,
            invalidated_assumptions,
            unknowns,
            obligations,
            indeterminate_effects,
            prepared_operations,
            recommended_affordances,
            invalidators,
            privacy_generation_id,
        };
        if record.to_bytes()? != bytes {
            return Err(ContractError::DigestMismatch);
        }
        // A consistently rewritten record still has to reproduce its sealed root.
        record.capsule.verify()?;
        Ok(record)
    }

    /// Publication slot of a handoff identity.
    pub fn slot(handoff_id: &HandoffId) -> Result<SlotName, DeploymentSessionError> {
        SlotName::parse(&format!(
            "handoff-{}",
            hex(ContentDigest::sha256(handoff_id.as_str().as_bytes()))
        ))
        .map_err(|_| DeploymentSessionError::Internal("handoff slot name".to_owned()))
    }
}

// ---------------------------------------------------------------------------------------------
// The agent-session journal and its pinned root.
// ---------------------------------------------------------------------------------------------

/// The deployment's session journal, held exclusively for the lifetime of one command.
#[derive(Debug)]
struct SessionJournal {
    root: PathBuf,
    directory: PathBuf,
    store: DurableSessionStore,
    _lock: SpoolLock,
}

enum JournalAccess {
    Existing,
    /// Only for an opening composed before a journal was present. If another
    /// opener won, retry through normal authorization against its journal.
    StartSession,
}

fn read_bounded(path: &Path, max: usize) -> Result<Option<Vec<u8>>, io::Error> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if !metadata.file_type().is_file() || metadata.len() > max as u64 {
        return Err(io::Error::other("not a bounded regular file"));
    }
    let mut bytes = Vec::new();
    File::open(path)?
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > max {
        return Err(io::Error::other("file exceeds its read bound"));
    }
    Ok(Some(bytes))
}

/// Admits a deployment root while canonicalizing OS-level ancestor symlinks (such as macOS
/// `/tmp` -> `/private/tmp` and `/var` -> `/private/var`), while strictly refusing symlinks
/// at the deployment root itself or anywhere beneath it.
fn admit_deployment_root(root: &Path) -> Result<PathBuf, DeploymentSessionError> {
    for component in root.components() {
        if matches!(component, Component::ParentDir | Component::Prefix(_)) {
            return Err(DeploymentSessionError::StoreInvalid(
                "agent writer paths require ordinary directory ancestors".into(),
            ));
        }
    }
    let absolute = if root.is_absolute() {
        root.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|error| io_failure("agent writer directory", &error))?
            .join(root)
    };
    let leaf_meta = fs::symlink_metadata(&absolute)
        .map_err(|error| io_failure("agent writer directory", &error))?;
    if !leaf_meta.is_dir() || leaf_meta.file_type().is_symlink() {
        return Err(DeploymentSessionError::StoreInvalid(
            "deployment root cannot be a symlink or non-directory".into(),
        ));
    }
    let canonical = match (absolute.parent(), absolute.file_name()) {
        (Some(parent), Some(name)) if !parent.as_os_str().is_empty() => fs::canonicalize(parent)
            .map_err(|error| io_failure("agent writer directory", &error))?
            .join(name),
        _ => absolute,
    };
    let resolved_meta = fs::symlink_metadata(&canonical)
        .map_err(|error| io_failure("agent writer directory", &error))?;
    if !resolved_meta.is_dir() || resolved_meta.file_type().is_symlink() {
        return Err(DeploymentSessionError::StoreInvalid(
            "deployment root cannot be a symlink or non-directory".into(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (leaf_meta.dev(), leaf_meta.ino()) != (resolved_meta.dev(), resolved_meta.ino()) {
            return Err(DeploymentSessionError::StoreInvalid(
                "deployment root changed during admission".into(),
            ));
        }
    }
    admit_agent_directory(&canonical, false)?;
    Ok(canonical)
}

/// Existing writer ancestors must be ordinary directories. A live deployment cannot alias
/// a restored copy's independent agent writer through a symlink below its own unfenced ledger.
fn admit_agent_directory(path: &Path, allow_missing: bool) -> Result<(), DeploymentSessionError> {
    admit_agent_directory_labeled(path, allow_missing, None)
}

fn admit_agent_directory_labeled(
    path: &Path,
    allow_missing: bool,
    relative_label: Option<&str>,
) -> Result<(), DeploymentSessionError> {
    let mut current = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir | Component::Prefix(_) => {
                return Err(DeploymentSessionError::StoreInvalid(
                    "agent writer paths require ordinary directory ancestors".into(),
                ));
            }
            Component::CurDir => continue,
            _ => current.push(component),
        }
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
            Ok(_) => {
                let message = match relative_label {
                    Some(relative) => format!(
                        "agent writer path `{relative}` cannot traverse linked or non-directory state"
                    ),
                    None => {
                        "agent writer paths cannot traverse linked or non-directory state".into()
                    }
                };
                return Err(DeploymentSessionError::StoreInvalid(message));
            }
            Err(error) if allow_missing && error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(io_failure("agent writer directory", &error)),
        }
    }
    Ok(())
}

fn admit_agent_writer_paths(root: &Path) -> Result<PathBuf, DeploymentSessionError> {
    let root = admit_deployment_root(root)?;
    for relative in [
        "agent",
        SESSIONS_RELPATH,
        PUBLICATIONS_RELPATH,
        "agent/publications/roots",
        "agent/publications/tombstones",
        "agent/publications/spool",
        "agent/publications/spool/objects",
        "agent/publications/spool/staging",
        "agent/publications/spool/verified",
    ] {
        admit_agent_directory_labeled(&root.join(relative), true, Some(relative))?;
    }
    for relative in [
        "agent/sessions/LOCK",
        crate::deployment_backup::HISTORY_LOCK,
        "agent/sessions/journal.fssj",
        "agent/sessions/ROOT",
        "agent/sessions/ROOT.tmp",
        "agent/publications/LOCK",
        "agent/publications/spool/LOCK",
    ] {
        let metadata = match fs::symlink_metadata(root.join(relative)) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(io_failure("agent writer file", &error)),
        };
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            return Err(DeploymentSessionError::StoreInvalid(format!(
                "agent writer file `{relative}` cannot alias another deployment"
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.nlink() != 1 {
                return Err(DeploymentSessionError::StoreInvalid(format!(
                    "agent writer file `{relative}` cannot share a hardlinked journal or pin"
                )));
            }
        }
    }
    Ok(root)
}

/// A copied session or cached plan must not revive authority after restoration. Consult the
/// canonical ledger before opening either independent agent writer; do not repair any state.
fn ensure_agent_writable(root: &Path) -> Result<PathBuf, DeploymentSessionError> {
    check_agent_access(root, None, &|| false, None)
}

/// The V1 inspector owns replay and corruption classification. Its descriptor
/// read must still draw from the same allowance as layout and session reads.
struct AdmissionJournal<'a>(&'a MetadataReadBudget);

impl fss_ledger::JournalReadIo for AdmissionJournal<'_> {
    fn symlink_metadata(&self, path: &Path) -> io::Result<fss_ledger::JournalFileMetadata> {
        fss_ledger::HostJournalReadIo.symlink_metadata(path)
    }

    fn read_bounded(&self, path: &Path, maximum: usize) -> io::Result<Vec<u8>> {
        self.0
            .read_file(path, maximum, &|| false)?
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
    }
}

fn check_agent_access(
    root: &Path,
    allowance: Option<&MetadataReadBudget>,
    cancelled: &dyn Fn() -> bool,
    held: Option<&cancellation::DeploymentLocks>,
) -> Result<PathBuf, DeploymentSessionError> {
    let root = admit_agent_writer_paths(root)?;
    match fs::symlink_metadata(root.join(crate::deployment_backup::RESTORE_INCOMPLETE_FILENAME)) {
        Ok(_) => {
            return Err(DeploymentSessionError::StoreInvalid(
                INCOMPLETE_RECOVERY.to_owned(),
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(io_failure("deployment recovery marker", &error)),
    }
    let local = MetadataReadBudget::default();
    let budget = allowance.unwrap_or(&local);
    let checkpoint = || -> Result<(), DeploymentSessionError> {
        if budget.observe_cancellation(cancelled()) {
            return Err(SessionTimeError::Cancelled.into());
        }
        Ok(())
    };
    let layout_bytes = budget
        .read_file(&root.join("LAYOUT"), 4096, cancelled)
        .map_err(|error| {
            if budget.was_cancelled() {
                return DeploymentSessionError::from(SessionTimeError::Cancelled);
            }
            io_failure("deployment layout", &error)
        })?
        .ok_or_else(|| {
            DeploymentSessionError::StoreInvalid("deployment layout is missing".into())
        })?;
    let layout_text = std::str::from_utf8(&layout_bytes)
        .map_err(|_| DeploymentSessionError::StoreInvalid("deployment layout encoding".into()))?;
    let fence_id = fss_core::ObjectId::parse(crate::deployment_backup::RESTORE_FENCE_OBJECT_ID)?;

    if let Ok(layout) = crate::DeploymentLayout::parse_canonical_text(layout_text) {
        checkpoint()?;
        let ledger = fss_ledger::inspect_durable_with_io(
            &AdmissionJournal(budget),
            root.join("ledger/journal.fssj"),
            &layout.site_lineage,
            fss_ledger::DurableLedgerLimits {
                max_journal_bytes: 64 * 1024 * 1024,
            },
        )
        .map_err(|_| {
            DeploymentSessionError::StoreInvalid("deployment authority is invalid".into())
        })?;
        checkpoint()?;
        if ledger.status != fss_ledger::DurableLedgerStatus::Present || !ledger.is_clean() {
            return Err(DeploymentSessionError::StoreInvalid(
                "deployment authority requires recovery".into(),
            ));
        }
        if let Some(head) = ledger.snapshot.objects.get(&fence_id) {
            if head.family != crate::deployment_backup::FAMILY_RESTORE_FENCE
                || head.plane != fss_core::Plane::Authority
            {
                return Err(DeploymentSessionError::StoreInvalid(
                    "deployment recovery fence namespace is invalid".into(),
                ));
            }
            // The spool reader owns the descriptor. Prepay its complete
            // payload ceiling, including attempts that fail verification.
            const FENCE_LIMIT: usize = 4096;
            budget
                .reserve_read(FENCE_LIMIT)
                .map_err(|error| io_failure("deployment recovery fence allowance", &error))?;
            let bytes = fss_publication::read_verified(
                root.join("objects"),
                head.payload_digest,
                FENCE_LIMIT,
            )
            .map_err(|_| DeploymentSessionError::StoreInvalid(INVALID_FENCE_CUSTODY.into()))?;
            let fence =
                crate::deployment_backup::RestoreFence::from_bytes(&bytes, head.payload_digest)
                    .map_err(|_| {
                        DeploymentSessionError::StoreInvalid(
                            "deployment recovery fence policy is invalid".into(),
                        )
                    })?;
            checkpoint()?;
            if fence.agent_state_read_only() {
                return Err(DeploymentSessionError::StoreInvalid(
                    HISTORICAL_AGENT_STATE.into(),
                ));
            }
        }
        return Ok(root);
    }

    let layout_v2 = crate::migration::DeploymentLayoutV2::parse_canonical_text(layout_text)
        .map_err(|_| DeploymentSessionError::StoreInvalid("deployment layout is invalid".into()))?;
    match fs::symlink_metadata(root.join(crate::migration::MIGRATE_INCOMPLETE_FILENAME)) {
        Ok(_) => {
            return Err(DeploymentSessionError::StoreInvalid(
                "deployment migration is incomplete".to_owned(),
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(io_failure("deployment migration marker", &error)),
    }
    let objects_dir = root.join(&layout_v2.objects_relpath);
    let ledger_dir = root.join(&layout_v2.ledger_relpath);
    for dir in [
        objects_dir.as_path(),
        objects_dir.join("packs").as_path(),
        ledger_dir.as_path(),
        ledger_dir.join("epochs").as_path(),
    ] {
        match fs::symlink_metadata(dir) {
            Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {}
            _ => {
                return Err(DeploymentSessionError::StoreInvalid(
                    "v2 deployment authority directories are missing or invalid".into(),
                ));
            }
        }
    }
    let inspect = || {
        let max_bytes = 64 * 1024 * 1024;
        let limits = fss_ledger::ReceiptProofBudget {
            max_bytes,
            max_epochs: max_bytes / fss_ledger::EPOCH_HEADER_LEN as u64 + 1,
            max_records: max_bytes / fss_ledger::EPOCH_RECORD_HEADER_LEN as u64 + 1,
        };
        fss_ledger::EpochLedgerInspection::read_bounded(
            &ledger_dir,
            &layout_v2.site_lineage,
            limits,
            &|work| {
                if budget.observe_cancellation(cancelled()) {
                    return Err(io::Error::other("session admission cancelled"));
                }
                let bytes = usize::try_from(work.bytes_read)
                    .map_err(|_| io::Error::other("session admission size"))?;
                budget.reserve_read(bytes)
            },
        )
        .map_err(|_| {
            if budget.was_cancelled() {
                return DeploymentSessionError::from(SessionTimeError::Cancelled);
            }
            budget.fail();
            DeploymentSessionError::StoreInvalid("deployment authority is invalid".into())
        })
    };
    let inspected = inspect()?;
    if inspected.incomplete_tail {
        return Err(DeploymentSessionError::StoreInvalid(
            "deployment authority requires recovery".into(),
        ));
    }
    let mut latest_fence = None;
    for (position, batch) in inspected.batches.iter().enumerate() {
        for delta in &batch.deltas {
            if delta.object_id == fence_id {
                latest_fence = Some((position, delta));
            }
        }
    }
    if let Some((position, delta)) = latest_fence {
        if delta.family != crate::deployment_backup::FAMILY_RESTORE_FENCE
            || delta.plane != fss_core::Plane::Authority
        {
            return Err(DeploymentSessionError::StoreInvalid(
                "deployment recovery fence namespace is invalid".into(),
            ));
        }
        let invalid = || DeploymentSessionError::StoreInvalid(INVALID_FENCE_CUSTODY.into());
        // Most live sites have no restoration fence. In that case the pack
        // writer may stay active. For a fence, pin both storage owners and
        // confirm the complete authority prefix again after taking the locks.
        let shared = if let Some(locks) = held {
            locks.verify(&root)?;
            None
        } else {
            let locks =
                cancellation::lock_native_fence(&root, layout_bytes, budget).map_err(|error| {
                    match error {
                        DeploymentSessionError::StoreLocked => error,
                        _ => invalid(),
                    }
                })?;
            if inspect()? != inspected {
                return Err(invalid());
            }
            Some(locks)
        };
        let fence = crate::deployment_backup::verify_restore_fence(
            &root, &layout_v2, &inspected, position, budget, cancelled,
        )
        .map_err(|_| {
            if budget.was_cancelled() {
                return DeploymentSessionError::from(SessionTimeError::Cancelled);
            }
            budget.fail();
            invalid()
        })?;
        if let Some(locks) = &shared {
            locks.verify(&root)?;
        }
        if let Some(locks) = held {
            locks.verify(&root)?;
        }
        checkpoint()?;
        if fence.agent_state_read_only() {
            return Err(DeploymentSessionError::StoreInvalid(
                HISTORICAL_AGENT_STATE.into(),
            ));
        }
    }
    check_migrated_owner(&root, budget, cancelled)?;
    Ok(root)
}

// A migration receipt is a reason to refuse a writer, never a grant. The ordinary
// agent backup reader independently validates its complete authority prefix.
fn check_migrated_owner(
    root: &Path,
    budget: &MetadataReadBudget,
    cancelled: &dyn Fn() -> bool,
) -> Result<(), DeploymentSessionError> {
    let invalid = || DeploymentSessionError::StoreInvalid(UNOWNED_AGENT_STATE.into());
    let historical = root
        .join(crate::deployment_backup::HISTORY_LOCK)
        .try_exists()
        .map_err(|_| invalid())?;
    let path = root.join(crate::migration::MIGRATION_RECEIPT_FILENAME);
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound && !historical => return Ok(()),
        Ok(meta) if meta.is_file() => {}
        _ => return Err(invalid()),
    }
    const MAX_RECEIPT_BYTES: usize = 16 * 1024 * 1024;
    let receipt = budget
        .read_file(&path, MAX_RECEIPT_BYTES, cancelled)
        .map_err(|_| {
            if budget.was_cancelled() {
                SessionTimeError::Cancelled.into()
            } else {
                invalid()
            }
        })?
        .ok_or_else(invalid)?;
    let receipt = crate::migration::MigrationEquivalenceReceipt::from_canonical_json(
        std::str::from_utf8(&receipt).map_err(|_| invalid())?,
        MAX_RECEIPT_BYTES,
    )
    .map_err(|_| invalid())?;
    if receipt.agent_files_verified == 0 && !historical {
        return Ok(());
    }
    if !historical || receipt.agent_files_verified == 0 {
        return Err(invalid());
    }
    crate::migration::v1_to_v2::verify_history_layout(root).map_err(|_| invalid())?;
    Err(DeploymentSessionError::StoreInvalid(
        MIGRATED_AGENT_STATE.into(),
    ))
}

impl SessionJournal {
    /// A command naming a session cannot create the store it expects to find.
    fn open(root: &Path) -> Result<Self, DeploymentSessionError> {
        Self::acquire(root, JournalAccess::Existing)
    }

    fn acquire(root: &Path, access: JournalAccess) -> Result<Self, DeploymentSessionError> {
        let root = ensure_agent_writable(root)?;
        let directory = root.join(SESSIONS_RELPATH);
        let lock_path = directory.join(SESSION_LOCK_FILE);
        let journal = directory.join(SESSION_JOURNAL_FILE);
        let pin_path = directory.join(SESSION_ROOT_PIN_FILE);
        let staged_pin = directory.join(format!("{SESSION_ROOT_PIN_FILE}.tmp"));
        let exists = |path: &Path| {
            path.try_exists()
                .map_err(|error| io_failure("session store lookup", &error))
        };
        // No session files may be created on a failed inventory check. A
        // concurrent first opener publishes only after creating the journal,
        // so its in-flight inventory can invalidate our empty-site snapshot.
        if matches!(access, JournalAccess::StartSession)
            && let Err(error) = learning::preflight_publication_inventory(&root, false)
        {
            if exists(&journal)? && exists(&lock_path)? {
                return Err(DeploymentSessionError::StoreLocked);
            }
            return Err(error);
        }
        let create_lock = !exists(&lock_path)?;
        if create_lock {
            if exists(&journal)? || exists(&pin_path)? || exists(&staged_pin)? {
                // The owner may have appeared between the two lookups.
                if exists(&lock_path)? {
                    return Err(DeploymentSessionError::StoreLocked);
                }
                return Err(DeploymentSessionError::StoreInvalid(
                    "session data exists without its owner lock".to_owned(),
                ));
            }
            if matches!(access, JournalAccess::Existing) {
                return Err(DeploymentSessionError::SessionUnknown);
            }
            fs::create_dir_all(&directory)
                .map_err(|error| io_failure("session directory", &error))?;
        }
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(create_lock)
            .truncate(false)
            .open(&lock_path)
            .map_err(|error| {
                if create_lock && error.kind() == io::ErrorKind::AlreadyExists {
                    DeploymentSessionError::StoreLocked
                } else if !create_lock && error.kind() == io::ErrorKind::ReadOnlyFilesystem {
                    DeploymentSessionError::SessionStorageReadOnly
                } else {
                    io_failure("session lock", &error)
                }
            })?;
        let lock = match SpoolLock::try_acquire(lock, Arc::new(HostSpoolIo)) {
            Ok(lock) => lock,
            Err(TryLockError::WouldBlock) => return Err(DeploymentSessionError::StoreLocked),
            Err(TryLockError::Error(error)) => return Err(io_failure("session lock", &error)),
        };
        ensure_agent_writable(&root)?;
        // A successful preflight can also lose the race. Never publish a
        // second mission from an opening prepared without this history.
        if matches!(access, JournalAccess::StartSession) && exists(&journal)? {
            return Err(DeploymentSessionError::StoreLocked);
        }
        let pin = read_bounded(&pin_path, MAX_PIN_BYTES)
            .map_err(|error| io_failure("session root pin", &error))?
            .map(|bytes| {
                std::str::from_utf8(&bytes)
                    .ok()
                    .and_then(|text| ContentDigest::parse(text.trim_end()).ok())
                    .ok_or_else(|| {
                        DeploymentSessionError::StoreInvalid(
                            "the pinned session root is malformed".to_owned(),
                        )
                    })
            })
            .transpose()?;
        let limits = DurableSessionLimits::default();
        let mut store = match read_bounded(&journal, MAX_SESSION_JOURNAL_BYTES)
            .map_err(|error| io_failure("session journal", &error))?
        {
            None => {
                if pin.is_some() || exists(&staged_pin)? {
                    return Err(DeploymentSessionError::StoreInvalid(
                        "the pinned session journal is missing".to_owned(),
                    ));
                }
                // A lock alone may be left by an interrupted first open. Check
                // ownership before deciding that there is no session to read.
                if matches!(access, JournalAccess::Existing) {
                    return Err(DeploymentSessionError::SessionUnknown);
                }
                DurableSessionStore::create(&journal, limits)?
            }
            Some(bytes) => {
                let report = fss_ledger::recover_bytes(&bytes).map_err(|error| {
                    DeploymentSessionError::StoreInvalid(format!("session journal: {error}"))
                })?;
                if report.incomplete_tail().is_some() {
                    return Err(DeploymentSessionError::StoreInvalid(
                        "the session journal ends in an incomplete append; explicit recovery is \
                         required"
                            .to_owned(),
                    ));
                }
                let last = report.last_root();
                let admitted = match pin {
                    // A crash between a committed append and the pin replace leaves the pin on
                    // an earlier committed record of this same journal.
                    Some(pinned) => {
                        pinned == last
                            || report
                                .records()
                                .iter()
                                .any(|record| record.root() == pinned)
                    }
                    // A crash inside creation: only the initial checkpoint and the workspace
                    // initialization can precede the first pin.
                    None => report.records().len() <= 2,
                };
                if !admitted {
                    return Err(DeploymentSessionError::StoreInvalid(
                        "the session journal does not extend its pinned root (rollback or \
                         foreign journal)"
                            .to_owned(),
                    ));
                }
                // Coordination-aware reader: a journal whose case history was initialized is
                // replayed in full; a session-only journal reads exactly as before.
                DurableSessionStore::open_existing_with_coordination(
                    &journal,
                    last,
                    limits,
                    WorkClaimLimits::default(),
                )?
            }
        };
        store.initialize_workspaces(WorkspaceLimits::default())?;
        let journal = Self {
            root,
            directory,
            store,
            _lock: lock,
        };
        journal.pin(pin)?;
        Ok(journal)
    }

    /// Atomically replaces the pinned root with the committed root when they differ.
    fn pin(&self, current: Option<ContentDigest>) -> Result<(), DeploymentSessionError> {
        self.pin_with_budget(current, None)
    }

    fn pin_with_budget(
        &self,
        current: Option<ContentDigest>,
        budget: Option<&MetadataReadBudget>,
    ) -> Result<(), DeploymentSessionError> {
        check_agent_access(&self.root, budget, &|| false, None)?;
        let root = self.store.committed_root();
        if current == Some(root) {
            return Ok(());
        }
        let temporary = self.directory.join(format!("{SESSION_ROOT_PIN_FILE}.tmp"));
        let target = self.directory.join(SESSION_ROOT_PIN_FILE);
        let write = || -> io::Result<()> {
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&temporary)?;
            file.write_all(format!("{}\n", root.to_text()).as_bytes())?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temporary, &target)?;
            File::open(&self.directory)?.sync_all()
        };
        write().map_err(|error| io_failure("session root pin", &error))
    }

    fn commit_pin(&self) -> Result<(), DeploymentSessionError> {
        self.pin(None)
    }

    /// Pin clock/expiry transitions even when admission refuses the operation.
    fn admit(
        &mut self,
        principal: &PrincipalId,
        session_id: &SessionId,
        now: TimestampNs,
    ) -> Result<AgentSession, DeploymentSessionError> {
        let previous = self.store.committed_root();
        let session = self.store.session(principal, session_id, now);
        self.pin(Some(previous))?;
        session.map_err(Into::into)
    }

    /// The live mask reader has prepaid this post-append guard. Preserve
    /// verified extensions of an older pin only on successful admission.
    fn admit_clock(
        &mut self,
        principal: &PrincipalId,
        session_id: &SessionId,
        now: TimestampNs,
        pin: ContentDigest,
        budget: &MetadataReadBudget,
    ) -> Result<(), DeploymentSessionError> {
        let previous = self.store.committed_root();
        let session = self.store.session(principal, session_id, now);
        let current = if session.is_ok() { pin } else { previous };
        self.pin_with_budget(Some(current), Some(budget))?;
        session.map(|_| ()).map_err(Into::into)
    }

    /// One-way, idempotent initialization of coordination and case history (fixed ceilings),
    /// committed and pinned before any case command runs.
    fn enable_cases(&mut self) -> Result<(), DeploymentSessionError> {
        if self.store.investigations_enabled() {
            return Ok(());
        }
        self.store.enable_coordination(WorkClaimLimits::default())?;
        self.store
            .enable_investigations(InvestigationLimits::default())?;
        self.commit_pin()
    }
}

// ---------------------------------------------------------------------------------------------
// Root-last agent publications.
// ---------------------------------------------------------------------------------------------

/// Bounds of the agent publication directory.
#[must_use]
pub fn publication_limits() -> LocalPublicationLimits {
    LocalPublicationLimits::new(4_096, 64, 64, 131_072, SpoolLimits::default())
}

/// A decoded historical publication. Possessing one grants no session or effect authority.
#[derive(Clone, Debug, PartialEq)]
pub enum AgentRecoveryRecord {
    /// Original mission statement and objective.
    Mission(Box<MissionRecord>),
    /// Sealed handoff and its exact continuation state.
    Handoff(Box<HandoffRecord>),
    /// Previously compiled plan; never a new approval.
    Plan(Box<plan::PlanRecord>),
    /// Retained terminal execution episode.
    Episode(Box<episode::EpisodeRecord>),
    /// Immutable finding, including disagreements and withdrawals.
    Finding(Box<findings::FindingRecord>),
    /// Advisory proposal, never active policy.
    Feedback(Box<fss_core::AgentFeedbackProposal>),
    /// Captured single-episode learning, preserved without promotion or live authority.
    Learning(Box<fss_core::ExperienceCapsule>),
}

impl AgentRecoveryRecord {
    /// Native identity of the retained record, independent of its publication slot.
    pub fn identity(&self) -> &str {
        match self {
            Self::Mission(record) => record.mission_id.as_str(),
            Self::Handoff(record) => record.capsule.handoff_id.as_str(),
            Self::Plan(record) => &record.plan_id,
            Self::Episode(record) => &record.episode.episode_id,
            Self::Finding(record) => &record.finding_id,
            Self::Feedback(record) => &record.feedback_id,
            Self::Learning(record) => &record.experience_id,
        }
    }
}

/// Reuse the native record owners when admitting private recovery custody. No decoder here
/// creates a session, grants a lease, prepares an effect or reads an ambient clock.
pub(crate) fn decode_recovery_record(
    kind: &str,
    slot: &str,
    bytes: &[u8],
) -> Result<AgentRecoveryRecord, ContractError> {
    let record = match kind {
        "agent-mission" => {
            AgentRecoveryRecord::Mission(Box::new(MissionRecord::from_bytes(bytes)?))
        }
        "agent-handoff" => {
            AgentRecoveryRecord::Handoff(Box::new(HandoffRecord::from_bytes(bytes)?))
        }
        "agent-plan" => AgentRecoveryRecord::Plan(Box::new(plan::PlanRecord::from_bytes(bytes)?)),
        "agent-episode" => {
            AgentRecoveryRecord::Episode(Box::new(episode::EpisodeRecord::from_bytes(bytes)?))
        }
        "agent-finding" => {
            AgentRecoveryRecord::Finding(Box::new(findings::FindingRecord::from_bytes(bytes)?))
        }
        "agent-feedback" => {
            AgentRecoveryRecord::Feedback(Box::new(feedback::decode_proposal(bytes)?))
        }
        "agent-learning" => {
            AgentRecoveryRecord::Learning(Box::new(learning::decode_experience(bytes)?))
        }
        _ => return Err(ContractError::DigestMismatch),
    };
    let identity = if matches!(&record, AgentRecoveryRecord::Mission(_)) {
        ContentDigest::sha256(bytes)
    } else {
        ContentDigest::sha256(record.identity().as_bytes())
    };
    let prefix = kind
        .strip_prefix("agent-")
        .ok_or(ContractError::DigestMismatch)?;
    if slot != format!("{prefix}-{}", hex(identity)) {
        return Err(ContractError::DigestMismatch);
    }
    Ok(record)
}

fn publish_record(
    root: &Path,
    slot: &SlotName,
    kind: &str,
    record: &[u8],
    children: &[Vec<u8>],
    crash: Option<PublishCutPoint>,
) -> Result<LocalPublicationReceipt, DeploymentSessionError> {
    let root = ensure_agent_writable(root)?;
    let mut publisher =
        LocalRootPublisher::open(root.join(PUBLICATIONS_RELPATH), publication_limits())?;
    ensure_agent_writable(&root)?;
    let metadata = publisher.stage_object(record)?;
    let mut digests = Vec::with_capacity(children.len());
    for child in children {
        let digest = publisher.stage_object(child)?;
        if digest != metadata && !digests.contains(&digest) {
            digests.push(digest);
        }
    }
    let manifest = ObjectManifest::new(kind, digests, Some(metadata))
        .map_err(|error| DeploymentSessionError::Internal(format!("manifest: {error}")))?;
    if let Some(point) = crash {
        publisher.inject_crash_at(point);
    }
    Ok(publisher.publish(slot, &manifest)?)
}

/// One published agent root read back: its root and metadata record (every other child was
/// re-read and rehashed).
struct PublishedRecord {
    root: ContentDigest,
    record: Vec<u8>,
    /// Every other child digest, in manifest order (verified by `read_published` only).
    children: Vec<ContentDigest>,
}

fn read_published(
    root: &Path,
    slot: &SlotName,
) -> Result<Option<PublishedRecord>, DeploymentSessionError> {
    let directory = root.join(PUBLICATIONS_RELPATH);
    if !directory.is_dir() {
        return Ok(None);
    }
    let inspection = fss_publication::inspect(&directory, publication_limits())?;
    if inspection.is_broken_slot(slot) {
        return Err(DeploymentSessionError::HandoffInvalid(format!(
            "the root in slot {slot} failed verification (tampered or incomplete)"
        )));
    }
    let Some(visible) = inspection.root(slot) else {
        return Ok(None);
    };
    let tampered = |what: &str| {
        DeploymentSessionError::HandoffInvalid(format!("{what} of slot {slot} failed verification"))
    };
    let manifest_bytes = fss_publication::read_verified(&directory, visible.root, MAX_RECORD_BYTES)
        .map_err(|_| tampered("the manifest"))?;
    let manifest = ObjectManifest::from_canonical_bytes(&manifest_bytes)
        .map_err(|_| tampered("the manifest"))?;
    if manifest.root() != visible.root {
        return Err(tampered("the manifest root"));
    }
    let metadata = manifest
        .metadata_digest()
        .ok_or_else(|| tampered("the record"))?;
    let record = fss_publication::read_verified(&directory, metadata, MAX_RECORD_BYTES)
        .map_err(|_| tampered("the record"))?;
    for child in manifest.children() {
        if *child != metadata {
            fss_publication::read_verified(&directory, *child, MAX_RECORD_BYTES)
                .map_err(|_| tampered("a child"))?;
        }
    }
    Ok(Some(PublishedRecord {
        root: visible.root,
        record,
        children: manifest
            .children()
            .iter()
            .copied()
            .filter(|child| *child != metadata)
            .collect(),
    }))
}

/// Every verified record published in a slot whose name starts with `prefix`, from one
/// inspection of the agent publication directory (bounded by its publication limits). A broken
/// slot is refused, never skipped.
fn published_records(
    root: &Path,
    prefix: &str,
) -> Result<Vec<PublishedRecord>, DeploymentSessionError> {
    let directory = root.join(PUBLICATIONS_RELPATH);
    if !directory.is_dir() {
        return Ok(Vec::new());
    }
    let inspection = fss_publication::inspect(&directory, publication_limits())?;
    let mut out = Vec::new();
    for visible in inspection.visible_roots() {
        if !visible.slot.as_str().starts_with(prefix) {
            continue;
        }
        if inspection.is_broken_slot(&visible.slot) {
            return Err(DeploymentSessionError::StoreInvalid(format!(
                "the root in slot {} failed verification",
                visible.slot
            )));
        }
        let invalid = || {
            DeploymentSessionError::StoreInvalid(format!(
                "the record in slot {} failed verification",
                visible.slot
            ))
        };
        let manifest_bytes =
            fss_publication::read_verified(&directory, visible.root, MAX_RECORD_BYTES)
                .map_err(|_| invalid())?;
        let manifest =
            ObjectManifest::from_canonical_bytes(&manifest_bytes).map_err(|_| invalid())?;
        let metadata = manifest.metadata_digest().ok_or_else(invalid)?;
        let record = fss_publication::read_verified(&directory, metadata, MAX_RECORD_BYTES)
            .map_err(|_| invalid())?;
        out.push(PublishedRecord {
            root: visible.root,
            record,
            children: manifest
                .children()
                .iter()
                .copied()
                .filter(|child| *child != metadata)
                .collect(),
        });
    }
    Ok(out)
}

fn read_mission(
    root: &Path,
    digest: ContentDigest,
) -> Result<MissionRecord, DeploymentSessionError> {
    let slot = MissionRecord::slot(digest)?;
    let published = read_published(root, &slot)
        .map_err(|error| match error {
            DeploymentSessionError::HandoffInvalid(reason) => {
                DeploymentSessionError::StoreInvalid(reason)
            }
            other => other,
        })?
        .ok_or_else(|| {
            DeploymentSessionError::StoreInvalid(
                "the session's mission record is not published".to_owned(),
            )
        })?;
    if ContentDigest::sha256(&published.record) != digest {
        return Err(DeploymentSessionError::StoreInvalid(
            "the mission record does not match its digest".to_owned(),
        ));
    }
    MissionRecord::from_bytes(&published.record)
        .map_err(|_| DeploymentSessionError::StoreInvalid("malformed mission record".to_owned()))
}

/// Reads the exact record named by an already admitted workspace, preserving its original
/// bytes across projection changes. No caller may replace a missing or foreign goal with a
/// generic orientation objective.
fn mission_for_workspace(
    root: &Path,
    session: &AgentSession,
    workspace: &WorkspaceRevision,
) -> Result<MissionRecord, DeploymentSessionError> {
    let mission = read_mission(
        root,
        ContentDigest::parse(&workspace.capsule().objective_digest)?,
    )?;
    if mission.mission_id != session.mission_id
        || mission.session_id != session.session_id
        || mission.principal != session.principal_id
        || mission.site_lineage != session.current_anchor.site_lineage
    {
        return Err(DeploymentSessionError::StoreInvalid(
            "the retained mission record does not belong to this admitted session".to_owned(),
        ));
    }
    Ok(mission)
}

// ---------------------------------------------------------------------------------------------
// Situations.
// ---------------------------------------------------------------------------------------------

/// `plans` names the deployment root and the head snapshot: plans are mission state whose
/// effect obligations are live, so their state is always read from the head's effect journal,
/// whatever anchor the situation itself is compiled at.
#[allow(clippy::too_many_arguments)]
fn orient_bound(
    plans: Option<(&Path, &DeploymentSnapshot)>,
    snapshot: &DeploymentSnapshot,
    view: AgentView,
    principal: &PrincipalId,
    mission_id: &MissionId,
    session_id: &SessionId,
    limits: &OrientLimits,
    briefs: SessionBriefs,
    mission: &MissionRecord,
) -> Result<DeploymentOrientation, DeploymentSessionError> {
    if &mission.mission_id != mission_id
        || &mission.session_id != session_id
        || &mission.principal != principal
        || mission.site_lineage != snapshot.site_lineage
    {
        return Err(DeploymentSessionError::StoreInvalid(
            "the retained mission does not belong to this orientation scope".to_owned(),
        ));
    }
    // A snapshot is read-only. Hydration and other metered work debit the journal.
    // The opening preflight has no ledger yet. Once admitted, even an exact retry or
    // historical handoff uses today's balance, never the original grant alone.
    let remaining = briefs
        .session_ledger
        .map_or(mission.token_budget, SessionTokenLedger::available);
    if remaining == 0 {
        return Err(DurableSessionError::Session(ReferenceSessionError::BudgetExceeded).into());
    }
    let request = OrientRequest {
        view,
        principal: principal.clone(),
        // Preserve target-then-maximum negotiation when the whole view is affordable.
        budget_tokens: (remaining < u64::from(view.maximum_tokens())).then_some(remaining),
    };
    let binding = OrientSessionBinding {
        mission_id: mission_id.clone(),
        session_id: session_id.clone(),
        mission: Some(mission.orientation_brief()),
        mission_progress: briefs.mission_progress,
        cases: briefs.cases,
        claims: briefs.claims,
        findings: briefs.findings,
        supervisions: briefs.supervisions,
        captured_learning: briefs.captured_learning.map(|inventory| inventory.briefs),
        trauma_warnings: match plans {
            Some((root, _)) if briefs.advisory_memory_allowed => {
                // Keep derived advisory decay anchor-pinned to committed evidence time (matching
                // stateless `orient` and `follow`) so live runtime clock ticks never drift
                // situation fingerprints or spuriously publish workspace revisions on retries.
                Some(trauma_guard::derive_trauma_guard_warnings(
                    root,
                    principal,
                    evidence_now(snapshot).0,
                )?)
            }
            _ => None,
        },
        plans: match plans {
            Some((root, head)) => plan::plan_briefs(root, head, mission_id, principal)?,
            None => Vec::new(),
        },
        available_tokens: Some(remaining),
        spent_tokens: briefs.session_ledger.map(SessionTokenLedger::settled),
        capabilities: briefs.capabilities,
    };
    let mut orientation = match (briefs.session_view, briefs.session_ledger) {
        (true, Some(ledger)) => {
            orient_deployment_for_session(snapshot, &request, limits, &binding, ledger.available())?
        }
        _ => orient_deployment_for(snapshot, &request, limits, Some(&binding))?,
    };
    if let Some(ledger) = briefs.session_ledger {
        describe_session_balance(&mut orientation, ledger);
    }
    Ok(orientation)
}

/// Keep the verified journal balance separate from this view's unused context
/// allowance. Never report an opening preflight as a verified session balance.
fn describe_session_balance(orientation: &mut DeploymentOrientation, ledger: SessionTokenLedger) {
    orientation.session_ledger = Some(ledger);
    let balance = ledger.available();
    orientation.degradation.push(format!(
        "The session journal has {balance} tokens available at admission. Constructing a view \
         does not debit the session."
    ));
}

/// The session's own agent-plane state its situation lists: open cases, non-terminal claims,
/// and active findings.
struct SessionBriefs {
    session_ledger: Option<SessionTokenLedger>,
    session_view: bool,
    mission_progress: Option<crate::agent_orient::OrientMissionProgress>,
    cases: Vec<OrientCaseBrief>,
    claims: Vec<OrientClaimBrief>,
    findings: Vec<OrientFindingBrief>,
    supervisions: Option<
        Vec<crate::agent_session::checkpoint::journal::supervision::SupervisionInventoryEntry>,
    >,
    advisory_memory_allowed: bool,
    captured_learning: Option<learning::CapturedLearningInventory>,
    capabilities: Option<BTreeSet<String>>,
}

impl SessionBriefs {
    // Only an admitted balance can establish exhaustion. Preserve the separate
    // error contracts of internal projections and the uncharged opening preflight.
    fn require_session_credit(&self) -> Result<(), DeploymentSessionError> {
        if self
            .session_ledger
            .is_some_and(|ledger| ledger.available() == 0)
        {
            return Err(DeploymentSessionError::SessionGrantExhausted);
        }
        Ok(())
    }

    /// Publish the verified balance on current lifecycle views. Opening preflight
    /// has no verified balance. Internal projections and immutable handoff records
    /// keep their original view-bound publication and compression identities.
    fn for_session_view(mut self) -> Result<Self, DeploymentSessionError> {
        self.require_session_credit()?;
        self.session_view = true;
        Ok(self)
    }
}

impl Default for SessionBriefs {
    fn default() -> Self {
        // Used only for the opening orientation, before this new identity can own work.
        Self {
            session_ledger: None,
            session_view: false,
            mission_progress: None,
            cases: Vec::new(),
            claims: Vec::new(),
            findings: Vec::new(),
            supervisions: Some(Vec::new()),
            advisory_memory_allowed: true,
            captured_learning: Some(learning::CapturedLearningInventory::default()),
            capabilities: None,
        }
    }
}

/// The cases (as of `anchor`), work claims (live state, at `now`), and active findings
/// `session` sees.
fn session_briefs(
    root: &Path,
    store: &dyn crate::agent_session::checkpoint::journal::projection::SessionProjection,
    session: &AgentSession,
    snapshot: &DeploymentSnapshot,
    now: TimestampNs,
) -> Result<SessionBriefs, DeploymentSessionError> {
    let anchor = &snapshot.anchor;
    let admitted = [
        "CAP-AGENT-SESSION-READ-001",
        "CAP-AGENT-SESSION-WRITE-001",
        "CAP-AGENT-SITUATION-READ-001",
        "CAP-AGENT-INVESTIGATE-001",
    ]
    .iter()
    .all(|capability| session.capabilities.contains(*capability))
        && session.privacy_scope.contains("private:property");
    let supervisions = if admitted {
        // Never turn corruption, stale supplied authority, or a clock failure into an empty
        // successful inventory. Unavailability is determined only by the live owner's grants.
        Some(
            store
                .supervision_inventory(session, now)
                .map_err(|error| DeploymentSessionError::StoreInvalid(error.to_string()))?,
        )
    } else {
        None
    };
    let mission_read_admitted = ["CAP-AGENT-SESSION-READ-001", "CAP-AGENT-SITUATION-READ-001"]
        .iter()
        .all(|capability| session.capabilities.contains(*capability))
        && session.privacy_scope.contains(SESSION_PRIVACY_SCOPE);
    let mission_current_admitted = admitted
        && [
            "CAP-AGENT-PLAN-PREPARE-001",
            "CAP-AGENT-CASE-WRITE-001",
            "CAP-AGENT-WORK-CLAIM-001",
        ]
        .iter()
        .all(|capability| session.capabilities.contains(*capability));
    let mission_progress = if mission_read_admitted {
        store
            .mission_head_for_projection(session, now)
            .map_err(|error| DeploymentSessionError::StoreInvalid(error.to_string()))?
            .map(|revision| {
                // The authenticated journal proves this enrollment and retained assessment.
                // Narrower read grants must not turn it into an absent legacy profile, but
                // they do not admit current plan, episode or complete closure validation.
                let current = if mission_current_admitted {
                    mission::projection_current(root, snapshot, store, session, &revision, now)
                        .map_err(|error| DeploymentSessionError::StoreInvalid(error.to_string()))?
                } else {
                    false
                };
                Ok::<_, DeploymentSessionError>(crate::agent_orient::OrientMissionProgress {
                    revision,
                    current,
                })
            })
            .transpose()?
    } else {
        None
    };
    let captured_learning = if mission_read_admitted {
        Some(learning::captured_inventory(root, store, session, now)?)
    } else {
        None
    };
    Ok(SessionBriefs {
        session_ledger: Some(store.token_ledger_for_projection(session, now)?),
        session_view: false,
        mission_progress,
        captured_learning,
        cases: investigation::case_briefs(store, session, anchor),
        claims: claims::claim_briefs(store, session, now),
        findings: findings::finding_briefs(root, session)?,
        supervisions,
        advisory_memory_allowed: session
            .capabilities
            .contains("CAP-AGENT-SITUATION-READ-001")
            && session.privacy_scope.contains(SESSION_PRIVACY_SCOPE),
        capabilities: Some(session.capabilities.clone()),
    })
}

/// The effect facts of one plan's operation and obligation at the head, projected at this
/// registered boundary so cognition modules (plans, episodes) never hold effect-plane types.
struct OperationFacts {
    operation_id: String,
    effect_class: String,
    idempotency_key: String,
    request_digest: ContentDigest,
    precondition_digest: ContentDigest,
    authority_principal: String,
    /// Registered effect-state spelling.
    state: &'static str,
    /// Whether the operation was ever committed (dispatched).
    dispatched: bool,
    /// Digest of the journal-owned receipt.
    receipt_digest: ContentDigest,
    /// Result or observation digest, when recorded.
    result_digest: Option<ContentDigest>,
    /// Stable error code, when recorded.
    error_code: Option<String>,
    /// Journal time from preparation to the latest transition.
    effect_span_ns: i128,
    /// The operation's obligation, when it is in the journal.
    obligation: Option<ObligationFacts>,
}

/// One obligation's identity, registered state spelling, and terminal proof.
struct ObligationFacts {
    obligation_id: String,
    operation_id: String,
    state: &'static str,
    proof_digest: Option<ContentDigest>,
}

/// The effect facts of `operation_id` (and `obligation_id`) in `head`, if it was prepared.
fn operation_facts(
    head: &DeploymentSnapshot,
    operation_id: &str,
    obligation_id: &str,
) -> Option<OperationFacts> {
    let receipt = head
        .operations
        .iter()
        .find(|operation| operation.intent.operation_id.as_str() == operation_id)?;
    let obligation = head
        .obligations
        .iter()
        .find(|obligation| obligation.obligation_id.as_str() == obligation_id)
        .map(|obligation| ObligationFacts {
            obligation_id: obligation.obligation_id.as_str().to_owned(),
            operation_id: obligation.operation_id.as_str().to_owned(),
            state: match obligation.state {
                ObligationState::Pending => "pending",
                ObligationState::Verified => "verified",
                ObligationState::Failed => "failed",
                ObligationState::Indeterminate => "indeterminate",
                ObligationState::Cancelled => "cancelled",
            },
            proof_digest: obligation.proof_digest,
        });
    Some(OperationFacts {
        operation_id: receipt.intent.operation_id.as_str().to_owned(),
        effect_class: receipt.intent.effect_class.clone(),
        idempotency_key: receipt.intent.idempotency_key.as_str().to_owned(),
        request_digest: receipt.intent.request_digest,
        precondition_digest: receipt.intent.precondition_digest,
        authority_principal: receipt.authority.principal.clone(),
        state: receipt.state.as_str(),
        dispatched: receipt.committed_at.is_some(),
        receipt_digest: receipt.receipt_digest(),
        result_digest: receipt.result_digest,
        error_code: receipt.error_code.clone(),
        effect_span_ns: receipt.updated_at.0.saturating_sub(receipt.prepared_at.0),
        obligation,
    })
}

/// A live session located in the deployment's committed history.
struct SessionPosition {
    /// The live session.
    session: AgentSession,
    /// Its workspace head revision.
    workspace: WorkspaceRevision,
    /// The committed snapshot at the session's anchor.
    snapshot: DeploymentSnapshot,
    /// True when the deployment head lies past the session's anchor.
    head_moved: bool,
}

/// Resolves a live session's workspace anchor token against committed history.
fn session_position(
    journal: &mut SessionJournal,
    history: &DeploymentHistory,
    principal: &PrincipalId,
    session_id: &SessionId,
    now: TimestampNs,
) -> Result<SessionPosition, DeploymentSessionError> {
    let session = journal.admit(principal, session_id, now)?;
    let workspace = journal
        .store
        .workspace_head(principal, session_id, now)?
        .result
        .revision;
    let token_text = capsule_anchor_token(workspace.capsule()).ok_or_else(|| {
        DeploymentSessionError::StoreInvalid(
            "the workspace names no anchor-bound position".to_owned(),
        )
    })?;
    let token = AnchorToken::parse(token_text).ok_or_else(|| {
        DeploymentSessionError::StoreInvalid("the workspace anchor token is malformed".to_owned())
    })?;
    let position = resolve_anchor(history, &token).map_err(|refusal| {
        DeploymentSessionError::SessionStale(format!(
            "the session's anchor does not resolve in this deployment ({})",
            refusal.code()
        ))
    })?;
    let snapshot = history.snapshot_at(position)?;
    if snapshot.anchor != session.current_anchor {
        return Err(DeploymentSessionError::SessionStale(
            "the workspace anchor token and the session anchor disagree".to_owned(),
        ));
    }
    Ok(SessionPosition {
        session,
        workspace,
        snapshot,
        head_moved: position != history.head(),
    })
}

/// Seals a projected orientation publication so it can be handed off.
///
/// An orientation with bound effect cells is already sealed by its compile path. Any other
/// orientation is sealed here, after projection, over its complete proof-root set; the
/// publication digest then commits to that seal. The capsule, bindings, and sections are
/// unchanged.
pub(crate) fn sealed_publication(
    mut publication: ReferenceSituationPublication,
) -> Result<ReferenceSituationPublication, ReferenceError> {
    if !publication.situation.is_sealed() {
        publication.situation.seal_effect_bindings()?;
        publication.publication_digest = publication.computed_digest()?;
    }
    publication.verify()?;
    Ok(publication)
}

/// The workspace capsule of `orientation` for `session`, carrying `previous` forward.
struct CapsuleInput<'a> {
    session: &'a AgentSession,
    revision: u64,
    objective_digest: &'a str,
    base_anchor: &'a LedgerAnchor,
    orientation: &'a DeploymentOrientation,
    previous: Option<&'a SessionCapsule>,
    mode: WorkspaceWriteMode,
}

fn workspace_capsule(input: &CapsuleInput<'_>) -> Result<SessionCapsule, ContractError> {
    let orientation = input.orientation;
    let capsule = orientation.capsule();
    let assumptions = orientation_assumptions(orientation);
    let unknowns = capsule.frame.unknown.clone();
    let not_observable = vec!["site activity outside retained evidence".to_owned()];
    let obligations: Vec<String> = orientation
        .open_obligations
        .iter()
        .map(|id| id.as_str().to_owned())
        .collect();
    let bookmarked: Vec<ContentDigest> = orientation.proof_roots().iter().copied().collect();
    let next = capsule.frame.next.clone();
    let mut params = SessionCapsuleParams {
        session_id: input.session.session_id.clone(),
        revision: input.revision,
        principal: input.session.principal_id.as_str().to_owned(),
        capability_projection: input.session.capabilities.iter().cloned().collect(),
        objective_digest: input.objective_digest.to_owned(),
        base_anchor: input.base_anchor.clone(),
        current_anchor: capsule.anchor.clone(),
        situation_capsule_digest: capsule.decision_fingerprint()?.to_text(),
        active_hypotheses: Vec::new(),
        assumptions: Vec::new(),
        unknowns,
        not_observable_domains: not_observable,
        epistemic_debt: Vec::new(),
        open_obligations: obligations,
        budget_ledger: BudgetVector::builder()
            .tokens(input.session.token_budget)
            .build()
            .map_err(|_| ContractError::BudgetExhausted)?,
        bookmarked_evidence: bookmarked,
        next_actions: next,
        decision_digest: orientation.objective.decision_digest.clone(),
    };
    if let Some(old) = input.previous {
        // Every earlier assumption the fresh orientation does not restate becomes explicit
        // epistemic debt, never erased; a rebase moves all of them and invalidates every action.
        let moved: Vec<String> = old
            .assumptions
            .iter()
            .filter(|entry| {
                input.mode == WorkspaceWriteMode::Rebase || !assumptions.contains(entry)
            })
            .cloned()
            .collect();
        params.active_hypotheses = old.active_hypotheses.clone();
        params.unknowns = union(&old.unknowns, params.unknowns);
        params.not_observable_domains =
            union(&old.not_observable_domains, params.not_observable_domains);
        params.epistemic_debt = union(&old.epistemic_debt, moved);
        params.open_obligations = union(&old.open_obligations, params.open_obligations);
        params.bookmarked_evidence =
            union_digests(&old.bookmarked_evidence, params.bookmarked_evidence);
        params.next_actions = match input.mode {
            WorkspaceWriteMode::Rebase => Vec::new(),
            WorkspaceWriteMode::Advance => union(&old.next_actions, params.next_actions),
        };
    }
    params.assumptions = assumptions;
    SessionCapsule::new(params)
}

// ---------------------------------------------------------------------------------------------
// session.open
// ---------------------------------------------------------------------------------------------

/// One `session.open` request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenSessionRequest {
    /// Mission statement, verbatim.
    pub mission: String,
    /// Objective, verbatim.
    pub objective: String,
    /// Opening principal (an audit label; no authority is minted).
    pub principal: PrincipalId,
    /// Registered orientation view (`pulse`, `brief`, or `epistemic_map`).
    pub view: AgentView,
    /// Cumulative session token budget (`1..=MAX_SESSION_TOKEN_BUDGET`).
    pub token_budget: u64,
}

/// A durable session opened (or exactly re-opened) at the head.
#[derive(Clone, Debug, PartialEq)]
pub struct OpenedSession {
    /// The durable session.
    pub session: AgentSession,
    /// The published mission record.
    pub mission: MissionRecord,
    /// Root of the mission publication.
    pub mission_root: ContentDigest,
    /// The first workspace revision.
    pub revision: WorkspaceRevision,
    /// The situation at the head, bound to the session.
    pub orientation: DeploymentOrientation,
    /// Committed session-journal root after the open.
    pub journal_root: ContentDigest,
    /// Canonical request digest.
    pub request_digest: ContentDigest,
}

fn open_identities(
    site: &str,
    request: &OpenSessionRequest,
    anchor_token: &str,
) -> Result<(MissionId, SessionId, ContentDigest), ContractError> {
    let mission = digest_of("fss.reference_session_mission_identity.v1", |encoder| {
        encoder.text(site);
        encoder.text(&request.mission);
        encoder.text(&request.objective);
    });
    let request_digest = digest_of("fss.reference_session_open_request.v1", |encoder| {
        encoder.text(site);
        encoder.text(&request.mission);
        encoder.text(&request.objective);
        request.principal.encode_canonical(encoder);
        encoder.text(request.view.id());
        encoder.u64(request.token_budget);
        encoder.text(anchor_token);
    });
    let short = |digest: ContentDigest| hex(digest).chars().take(32).collect::<String>();
    Ok((
        MissionId::parse(format!("mission:{}", short(mission)))?,
        SessionId::parse(format!("session:{}", short(request_digest)))?,
        request_digest,
    ))
}

fn validate_open(request: &OpenSessionRequest) -> Result<(), DeploymentSessionError> {
    let invalid = |reason: &str| DeploymentSessionError::Internal(reason.to_owned());
    if request.mission.is_empty() || request.mission.len() > MAX_MISSION_BYTES {
        return Err(invalid("mission statement size"));
    }
    if request.objective.is_empty() || request.objective.len() > MAX_OBJECTIVE_BYTES {
        return Err(invalid("objective size"));
    }
    if request.token_budget == 0 || request.token_budget > MAX_SESSION_TOKEN_BUDGET {
        return Err(invalid("token budget"));
    }
    Ok(())
}

/// Opens a durable, mission-scoped session at the deployment head (AOP-001).
///
/// The mission record is published root-last first, then the session and its revision-zero
/// workspace are committed to the session journal and the journal root is pinned. An identical
/// request at the same head can return the existing session and opening revision when the current
/// grants still permit that workspace. Admission may advance the persisted clock or mark expiry.
/// An exact retry preserves the opening lease, workspace history and cumulative budget.
pub fn open_session(
    root: impl SessionRoot,
    request: &OpenSessionRequest,
) -> Result<OpenedSession, DeploymentSessionError> {
    let context = root.session_context();
    let root = context.root();
    validate_open(request)?;
    let limits = OrientLimits::default();
    let history = DeploymentHistory::read(root, &limits)?;
    let snapshot = history.snapshot_at(history.head())?;
    let token = snapshot_anchor_token(&snapshot);
    let (mission_id, session_id, request_digest) =
        open_identities(&snapshot.site_lineage, request, &token)?;
    let now = context.now(&snapshot, &request.principal)?;
    let mut mission = MissionRecord {
        mission_id: mission_id.clone(),
        session_id: session_id.clone(),
        principal: request.principal.clone(),
        site_lineage: snapshot.site_lineage.clone(),
        mission: request.mission.clone(),
        objective: request.objective.clone(),
        opening_anchor_token: token,
        view: request.view,
        token_budget: request.token_budget,
        created_at: now,
    };
    // Existing identities need live authorization before private memory is recomposed. Keep
    // the journal locked after lookup. A fresh root still admits its initial context before
    // creating any session files, preserving the existing failed-open boundary.
    let mut existing_journal =
        match fs::symlink_metadata(root.join(SESSIONS_RELPATH).join(SESSION_JOURNAL_FILE)) {
            Ok(_) => Some(SessionJournal::open(root)?),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(io_failure("session journal lookup", &error)),
        };
    if let Some(journal) = existing_journal.as_mut()
        && let Some(opened) = opening_retry::resume_if_present(
            root,
            journal,
            &snapshot,
            request,
            &mut mission,
            request_digest,
            &limits,
            now,
        )?
    {
        return Ok(opened);
    }
    let mission_digest = mission.digest();
    ensure_agent_writable(root)?;
    // Revision zero commits the probes chosen here. Rank with the grant we
    // will persist, so the first live read cannot change the decision merely
    // by replacing default capabilities with the actual session inventory.
    let capabilities: BTreeSet<_> = SESSION_CAPABILITIES
        .iter()
        .map(|cap| (*cap).to_owned())
        .collect();
    let orientation = orient_bound(
        Some((root, &snapshot)),
        &snapshot,
        request.view,
        &request.principal,
        &mission_id,
        &session_id,
        &limits,
        SessionBriefs {
            capabilities: Some(capabilities.clone()),
            ..SessionBriefs::default()
        },
        &mission,
    )?;
    let mut journal = match existing_journal {
        Some(journal) => {
            learning::preflight_publication_inventory(root, true)?;
            journal
        }
        None => SessionJournal::acquire(root, JournalAccess::StartSession)?,
    };
    let receipt = publish_record(
        root,
        &MissionRecord::slot(mission_digest)?,
        "agent-mission",
        &mission.to_bytes(),
        &[],
        None,
    )?;
    let capsule = orientation.capsule();
    let session = journal.store.open(
        AgentSessionParams {
            session_id: session_id.clone(),
            mission_id,
            principal_id: request.principal.clone(),
            capabilities,
            privacy_scope: BTreeSet::from([SESSION_PRIVACY_SCOPE.to_owned()]),
            current_anchor: capsule.anchor.clone(),
            view_id: request.view.id().to_owned(),
            token_budget: request.token_budget,
            symbol_table_generation: 0,
            last_acknowledged_situation_fingerprint: Some(capsule.decision_fingerprint()?),
            created_at_ns: mission.created_at.0,
            expires_at_ns: mission.created_at.0.saturating_add(SESSION_LEASE_NS),
        },
        capsule.contract_basis.clone(),
        now,
    )?;
    let first = workspace_capsule(&CapsuleInput {
        session: &session,
        revision: 0,
        objective_digest: &mission_digest.to_text(),
        base_anchor: &capsule.anchor,
        orientation: &orientation,
        previous: None,
        mode: WorkspaceWriteMode::Advance,
    })?;
    let revision = journal
        .store
        .publish_workspace(
            &request.principal,
            WorkspaceWrite {
                expected_head: None,
                capsule: first,
                mode: WorkspaceWriteMode::Advance,
            },
            now,
        )?
        .result;
    // An exact open retry may find a session with work created since its original workspace.
    // Keep that immutable opening revision, but return the current authorized work inventory.
    let orientation = orient_bound(
        Some((root, &snapshot)),
        &snapshot,
        request.view,
        &request.principal,
        &session.mission_id,
        &session.session_id,
        &limits,
        session_briefs(root, &journal.store, &session, &snapshot, now)?.for_session_view()?,
        &mission,
    )?;
    journal.commit_pin()?;
    Ok(OpenedSession {
        session,
        mission,
        mission_root: receipt.root,
        revision,
        orientation,
        journal_root: journal.store.committed_root(),
        request_digest,
    })
}

// ---------------------------------------------------------------------------------------------
// handoff
// ---------------------------------------------------------------------------------------------

/// One `handoff` request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HandoffRequest {
    /// Session to hand off.
    pub session_id: SessionId,
    /// The session's principal.
    pub principal: PrincipalId,
    /// Operator note, verbatim.
    pub note: Option<String>,
}

/// A handoff sealed and ready to publish root-last; the session store stays held until
/// [`Self::publish`].
#[derive(Debug)]
pub struct PreparedHandoff {
    journal: SessionJournal,
    root: PathBuf,
    runtime_time: bool,
    /// The record to publish.
    pub record: HandoffRecord,
    /// The session handed off, as read now.
    pub session: AgentSession,
    /// The workspace head handed off.
    pub workspace: WorkspaceRevision,
    /// The mission record.
    pub mission: MissionRecord,
    /// Exact lifecycle revision protected by the sealed orientation, when explicitly enrolled.
    pub mission_progress: Option<crate::agent_session::mission::MissionRevision>,
    /// Complete verified captured-learning graphs protected by the sealed orientation.
    learning_children: std::collections::BTreeMap<ContentDigest, Vec<u8>>,
    /// The sealed situation publication as of the session's anchor.
    pub publication: ReferenceSituationPublication,
    /// The orientation the publication was sealed from.
    pub orientation: DeploymentOrientation,
    /// Committed session-journal root when the handoff was prepared.
    pub journal_root: ContentDigest,
    /// Canonical request digest.
    pub request_digest: ContentDigest,
}

/// A published handoff.
#[derive(Clone, Debug, PartialEq)]
pub struct PublishedHandoff {
    /// The published record.
    pub record: HandoffRecord,
    /// Root-last publication receipt.
    pub receipt: LocalPublicationReceipt,
}

/// Seals a handoff of `request.session_id` as of the session's anchor (AOP-012). Nothing is
/// published until [`PreparedHandoff::publish`].
pub fn prepare_handoff(
    root: impl SessionRoot,
    request: &HandoffRequest,
) -> Result<PreparedHandoff, DeploymentSessionError> {
    let context = root.session_context();
    let root = context.root();
    if request
        .note
        .as_ref()
        .is_some_and(|note| note.is_empty() || note.len() > MAX_NOTE_BYTES)
    {
        return Err(DeploymentSessionError::Internal("note size".to_owned()));
    }
    let limits = OrientLimits::default();
    let history = DeploymentHistory::read(root, &limits)?;
    let head = history.snapshot_at(history.head())?;
    let now = context.now(&head, &request.principal)?;
    let mut journal = SessionJournal::open(root)?;
    let session = journal.admit(&request.principal, &request.session_id, now)?;
    let JournaledWorkspace {
        result: head_workspace,
        ..
    } = journal
        .store
        .workspace_head(&request.principal, &request.session_id, now)?;
    let workspace = head_workspace.revision;
    let capsule = workspace.capsule().clone();
    let mission = mission_for_workspace(root, &session, &workspace)?;
    let token_text = capsule_anchor_token(&capsule).ok_or_else(|| {
        DeploymentSessionError::StoreInvalid(
            "the workspace names no anchor-bound position".to_owned(),
        )
    })?;
    let token = AnchorToken::parse(token_text).ok_or_else(|| {
        DeploymentSessionError::StoreInvalid("the workspace anchor token is malformed".to_owned())
    })?;
    let position = resolve_anchor(&history, &token).map_err(|refusal| {
        DeploymentSessionError::SessionStale(format!(
            "the session's anchor does not resolve in this deployment ({})",
            refusal.code()
        ))
    })?;
    let snapshot = history.snapshot_at(position)?;
    if snapshot.anchor != session.current_anchor {
        return Err(DeploymentSessionError::SessionStale(
            "the workspace anchor token and the session anchor disagree".to_owned(),
        ));
    }
    let mut briefs = session_briefs(root, &journal.store, &session, &snapshot, now)?;
    briefs.require_session_credit()?;
    let learning_children = briefs
        .captured_learning
        .as_mut()
        .map(|inventory| std::mem::take(&mut inventory.objects))
        .unwrap_or_default();
    let mission_progress = briefs
        .mission_progress
        .as_ref()
        .map(|progress| progress.revision.clone());
    let orientation = orient_bound(
        Some((root, &head)),
        &snapshot,
        session.view,
        &session.principal_id,
        &session.mission_id,
        &session.session_id,
        &limits,
        briefs,
        &mission,
    )?;
    let publication = sealed_publication(orientation.publication.clone())?;
    let situation = orientation.capsule();
    // The situation fingerprint binds the session's cases, plans, and claims (their affordances
    // are inside the capsule identity): agent-plane state that changed without a workspace
    // revision yields a new handoff, while an identical retry keeps its identity.
    let situation_fingerprint = situation.decision_fingerprint()?;
    let handoff_id = HandoffId::parse(format!(
        "handoff:{}",
        hex(digest_of(
            "fss.reference_session_handoff_identity.v1",
            |encoder| {
                session.session_id.encode_canonical(encoder);
                encoder.digest(workspace.digest());
                encoder.text(token.as_str());
                encode_option(encoder, request.note.as_deref());
                encoder.i128(now.0);
                encoder.digest(situation_fingerprint);
                // Undisputed findings list no affordance, so they are bound explicitly.
                encoder.u32(orientation.active_findings.len() as u32);
                for finding in &orientation.active_findings {
                    encoder.text(finding);
                }
            }
        ))
        .chars()
        .take(32)
        .collect::<String>()
    ))?;
    let sealed = seal_reference_publication_handoff(
        &publication,
        handoff_id,
        now,
        TimestampNs(now.0.saturating_add(HANDOFF_LIFETIME_NS)),
    )?;
    // Obligations, indeterminate effects, and prepared operations are live effect state: they
    // are read from the head's effect journal, so an effect committed, reconciled, or prepared
    // after the session's anchor is never handed off stale (the situation stays anchor-bound).
    let open_obligations = head
        .open_obligations()
        .iter()
        .map(|obligation| obligation.obligation_id.as_str().to_owned())
        .collect();
    let indeterminate = head
        .indeterminate_operations()
        .iter()
        .map(|operation| operation.intent.operation_id.as_str().to_owned())
        .collect();
    let prepared = head
        .operations
        .iter()
        .filter(|operation| operation.state == EffectState::Prepared)
        .map(|operation| operation.intent.operation_id.as_str().to_owned())
        .collect();
    let record = HandoffRecord {
        capsule: sealed,
        anchor_token: token.as_str().to_owned(),
        view: session.view,
        situation_fingerprint,
        publication_digest: publication.publication_digest,
        compression_receipt_id: publication.compression_receipt.receipt_id.clone(),
        continuation: publication.context_pack.continuation.clone(),
        workspace_revision: capsule.revision,
        workspace_digest: workspace.digest(),
        session_digest: session.session_digest(),
        symbol_table_generation: session.symbol_table_generation,
        token_budget: session.token_budget,
        mission_digest: mission.digest(),
        note: request.note.clone(),
        assumptions: capsule.assumptions.clone(),
        invalidated_assumptions: capsule.epistemic_debt.clone(),
        unknowns: situation.frame.unknown.clone(),
        obligations: open_obligations,
        indeterminate_effects: indeterminate,
        prepared_operations: prepared,
        recommended_affordances: situation.frame.next.clone(),
        invalidators: orientation.validity.invalidators.clone(),
        privacy_generation_id: orientation.privacy_generation_id.clone(),
    };
    let request_digest = digest_of("fss.reference_session_handoff_request.v1", |encoder| {
        request.session_id.encode_canonical(encoder);
        request.principal.encode_canonical(encoder);
        encode_option(encoder, request.note.as_deref());
        head.anchor.encode_canonical(encoder);
    });
    journal.commit_pin()?;
    let journal_root = journal.store.committed_root();
    Ok(PreparedHandoff {
        journal,
        root: root.to_path_buf(),
        runtime_time: context.is_runtime(),
        record,
        session,
        workspace,
        mission,
        mission_progress,
        learning_children,
        publication,
        orientation,
        journal_root,
        request_digest,
    })
}

impl PreparedHandoff {
    /// Publishes the record root-last, with `children` (the rendered public projections) staged
    /// and verified beside it. Republishing an identical handoff is idempotent.
    pub fn publish(self, children: &[Vec<u8>]) -> Result<PublishedHandoff, DeploymentSessionError> {
        self.publish_at(children, None)
    }

    /// Re-admit a runtime handoff immediately before its root-last publication. A prepared
    /// projection cannot retain a live lease while rendering or waiting outside the owner.
    /// The published journal reference remains the exact historical preparation position.
    pub fn publish_with_time(
        mut self,
        children: &[Vec<u8>],
        authority: &dyn SessionTimeAuthority,
    ) -> Result<PublishedHandoff, DeploymentSessionError> {
        let now = SessionContext::runtime(&self.root, authority)
            .now_at(self.record.capsule.created_at, &self.session.principal_id)?;
        self.journal
            .admit(&self.session.principal_id, &self.session.session_id, now)?;
        if now >= self.record.capsule.expires_at {
            return Err(DeploymentSessionError::HandoffInvalid(
                "the prepared handoff expired before publication".to_owned(),
            ));
        }
        self.runtime_time = false;
        self.publish_at(children, None)
    }

    /// [`Self::publish`] with a crash injected at one publication cut point (tests only).
    pub fn publish_at(
        self,
        children: &[Vec<u8>],
        crash: Option<PublishCutPoint>,
    ) -> Result<PublishedHandoff, DeploymentSessionError> {
        if self.runtime_time {
            return Err(SessionTimeError::Denied.into());
        }
        let bytes = self.record.to_bytes()?;
        let mut retained = self.learning_children;
        for child in children {
            retained.insert(ContentDigest::sha256(child), child.clone());
        }
        if let Some(progress) = &self.mission_progress {
            let child = progress.as_bytes().to_vec();
            retained.insert(ContentDigest::sha256(&child), child);
        }
        retained.remove(&ContentDigest::sha256(&bytes));
        if retained.len().saturating_add(1) > publication_limits().max_children {
            return Err(DeploymentSessionError::StoreInvalid(
                "the complete handoff and captured-learning custody graph exceeds its child bound; no historical capture was omitted".to_owned(),
            ));
        }
        let retained_children: Vec<_> = retained.into_values().collect();
        let receipt = publish_record(
            &self.root,
            &HandoffRecord::slot(&self.record.capsule.handoff_id)?,
            "agent-handoff",
            &bytes,
            &retained_children,
            crash,
        )?;
        drop(self.journal);
        Ok(PublishedHandoff {
            record: self.record,
            receipt,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// session.resume
// ---------------------------------------------------------------------------------------------

/// One `session.resume` request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResumeRequest {
    /// Published handoff to accept.
    pub handoff_id: HandoffId,
    /// Resuming principal; it must be in the handoff's recipient scope.
    pub principal: PrincipalId,
}

/// An accepted handoff rebased onto the head.
#[derive(Clone, Debug, PartialEq)]
pub struct ResumedSession {
    /// The accepted handoff.
    pub handoff: HandoffRecord,
    /// Root of the handoff publication.
    pub handoff_publication_root: ContentDigest,
    /// The mission record.
    pub mission: MissionRecord,
    /// The session after the resume.
    pub session: AgentSession,
    /// The workspace revision the handoff named.
    pub handed_off: WorkspaceRevision,
    /// The workspace head after the resume.
    pub revision: WorkspaceRevision,
    /// Whether this resume committed a new workspace revision.
    pub committed: bool,
    /// Situation at the handoff's evidence anchor, reconstructed with current live agent state.
    /// This is not a historical snapshot of the agent state sealed by the handoff.
    pub basis: DeploymentOrientation,
    /// Situation at the head, bound to the session.
    pub result: DeploymentOrientation,
    /// Whether the sealed handoff fingerprint differs from the reconstructed `basis`.
    /// When true, `delta` cannot certify the complete change since that handoff: historical
    /// agent state is not reconstructed, and current action advice must be re-derived.
    pub handoff_situation_changed: bool,
    /// Evidence-axis comparison from the handoff anchor to the head, using current live agent
    /// state on both sides. Any silence certificate applies only to these reconstructed frames,
    /// never to the sealed handoff when `handoff_situation_changed` is true.
    pub delta: MeaningfulDelta,
    /// Every item of the delta, protected items first.
    pub items: Vec<FollowItem>,
    /// Every assumption, anchor-bound fact, and action invalidated since the handoff anchor.
    pub invalidated: Vec<String>,
    /// Whether the committed position moved since the handoff anchor.
    pub anchor_moved: bool,
    /// Committed session-journal root after the resume.
    pub journal_root: ContentDigest,
    /// Canonical request digest.
    pub request_digest: ContentDigest,
}

fn handoff_refusal(refusal: AnchorRefusal) -> DeploymentSessionError {
    DeploymentSessionError::HandoffInvalid(match refusal {
        AnchorRefusal::Foreign => {
            "the handoff was sealed in another deployment (foreign site lineage)".to_owned()
        }
        AnchorRefusal::Ahead => {
            "the handoff anchor lies past this deployment's committed head".to_owned()
        }
        AnchorRefusal::Unknown => {
            "the handoff anchor is not in this deployment's committed history".to_owned()
        }
    })
}

/// Everything invalidated between the handoff and the head, in a fixed order: the handoff's
/// workspace assumptions, its next actions, then the engine's protected changes and changed cells.
fn invalidations(
    handed_off: &SessionCapsule,
    handoff: &HandoffRecord,
    head_token: &str,
    delta: &MeaningfulDelta,
) -> Vec<String> {
    let mut out = Vec::new();
    for entry in &handed_off.assumptions {
        let (statement, text) = split_assumption(entry);
        out.push(format!(
            "assumption {statement} invalidated: \"{text}\" was bound to {} and the head is now {head_token}",
            handoff.anchor_token
        ));
    }
    for action in &handed_off.next_actions {
        out.push(format!(
            "next action {action} invalidated: it was listed at {} and must be re-derived at the head",
            handoff.anchor_token
        ));
    }
    out.extend(
        delta
            .invalidated_assumptions
            .iter()
            .map(|text| format!("engine: {text}")),
    );
    out.extend(
        delta
            .obligation_changes
            .iter()
            .map(|text| format!("obligation change: {text}")),
    );
    out.extend(
        delta
            .effect_uncertainty_changes
            .iter()
            .map(|text| format!("effect uncertainty change: {text}")),
    );
    out.extend(
        delta
            .removed_claim_ids
            .iter()
            .map(|claim| format!("claim {claim} removed")),
    );
    out.extend(delta.changed_cells.iter().map(|cell| {
        format!(
            "claim {} changed: now {} ({})",
            cell.claim_id(),
            cell.knowledge_state().as_str(),
            cell.disclosable_statement()
        )
    }));
    out
}

/// Accepts a published handoff and rebases its session onto the head (AOP-002).
///
/// Refuses an unknown handoff, a tampered or incomplete publication, an expired handoff, a
/// principal outside its recipient scope, and a handoff whose anchor does not resolve in this
/// deployment's committed history or whose session is not in this deployment's session journal
/// (foreign). When the committed position moved, the situation as of the handoff anchor is
/// compared with the head through the reference delta engine, every invalidated assumption and
/// anchor-bound fact is listed, and the session and workspace are rebased onto the head in one
/// atomic journal command. Both comparison frames use current live agent state; a separate
/// `handoff_situation_changed` guard reports when the reconstructed basis no longer matches the
/// sealed handoff. A changed current situation also advances the workspace at an unchanged
/// evidence position. Repeating a resume when both position and situation are current publishes
/// no further workspace revision.
pub fn resume_session(
    root: impl SessionRoot,
    request: &ResumeRequest,
) -> Result<ResumedSession, DeploymentSessionError> {
    let context = root.session_context();
    let root = context.root();
    let limits = OrientLimits::default();
    let history = DeploymentHistory::read(root, &limits)?;
    let head = history.snapshot_at(history.head())?;
    let now = context.now(&head, &request.principal)?;
    let published = read_published(root, &HandoffRecord::slot(&request.handoff_id)?)?
        .ok_or(DeploymentSessionError::HandoffUnknown)?;
    let handoff = HandoffRecord::from_bytes(&published.record).map_err(|error| {
        DeploymentSessionError::HandoffInvalid(format!(
            "the handoff record does not verify: {error}"
        ))
    })?;
    if handoff.capsule.handoff_id != request.handoff_id {
        return Err(DeploymentSessionError::HandoffInvalid(
            "the published record names another handoff".to_owned(),
        ));
    }
    if handoff.capsule.source_principal_id != request.principal {
        return Err(DeploymentSessionError::HandoffInvalid(
            "the resuming principal is outside the handoff's recipient scope".to_owned(),
        ));
    }
    let token = AnchorToken::parse(&handoff.anchor_token).ok_or_else(|| {
        DeploymentSessionError::HandoffInvalid("the handoff anchor token is malformed".to_owned())
    })?;
    let position = resolve_anchor(&history, &token).map_err(handoff_refusal)?;
    let basis_snapshot = history.snapshot_at(position)?;
    if basis_snapshot.anchor != handoff.capsule.anchor {
        return Err(DeploymentSessionError::HandoffInvalid(
            "the handoff anchor does not match this deployment's committed anchor".to_owned(),
        ));
    }
    let mut journal = SessionJournal::open(root)?;
    let principal = &handoff.capsule.source_principal_id;
    let session_id = &handoff.capsule.source_session_id;
    let session = journal
        .admit(principal, session_id, now)
        .map_err(|error| match error {
            DeploymentSessionError::SessionUnknown => DeploymentSessionError::HandoffInvalid(
                "the handoff's session is not open in this deployment (foreign, closed, or \
                 expired)"
                    .to_owned(),
            ),
            other => other,
        })?;
    if now >= handoff.capsule.expires_at {
        return Err(DeploymentSessionError::HandoffInvalid(
            "the handoff expired at the current admission time".to_owned(),
        ));
    }
    if session.mission_id != handoff.capsule.mission_id {
        return Err(DeploymentSessionError::HandoffInvalid(
            "the handoff's mission is not the session's mission".to_owned(),
        ));
    }
    let handed_off = journal
        .store
        .resume_workspace(principal, session_id, handoff.workspace_digest, now)
        .map_err(|error| match DeploymentSessionError::from(error) {
            DeploymentSessionError::SessionStale(_) | DeploymentSessionError::SessionUnknown => {
                DeploymentSessionError::HandoffInvalid(
                    "the handoff's workspace revision is not in this session's history".to_owned(),
                )
            }
            other => other,
        })?
        .result
        .revision;
    let mission = mission_for_workspace(root, &session, &handed_off)?;
    if mission.digest() != handoff.mission_digest {
        return Err(DeploymentSessionError::HandoffInvalid(
            "the handoff mission record differs from its admitted workspace".to_owned(),
        ));
    }
    let basis = orient_bound(
        Some((root, &head)),
        &basis_snapshot,
        handoff.view,
        principal,
        &session.mission_id,
        session_id,
        &limits,
        session_briefs(root, &journal.store, &session, &basis_snapshot, now)?.for_session_view()?,
        &mission,
    )?;
    let result = orient_bound(
        Some((root, &head)),
        &head,
        handoff.view,
        principal,
        &session.mission_id,
        session_id,
        &limits,
        session_briefs(root, &journal.store, &session, &head, now)?.for_session_view()?,
        &mission,
    )?;
    // A historical evidence anchor does not restore the old agent-plane state. Comparing two
    // freshly compiled frames alone would hide same-anchor case, plan or supervision changes.
    // Keep that mismatch separate from the valid evidence-axis delta rather than inventing a
    // delta class, reconstructing missing history, or stripping a required silence certificate.
    let handoff_situation_changed =
        handoff.situation_fingerprint != basis.capsule().decision_fingerprint()?;
    let result_fingerprint = result.capsule().decision_fingerprint()?;
    let delta = classify_reference_meaningful_delta(&basis.publication, &result.publication)?;
    let items = follow_items(&delta);
    let anchor_moved = position != head.position;
    let invalidated = if anchor_moved {
        invalidations(handed_off.capsule(), &handoff, &result.anchor_token, &delta)
    } else {
        Vec::new()
    };

    let current = journal
        .store
        .workspace_head(principal, session_id, now)?
        .result
        .revision;
    let old = current.capsule().clone();
    let head_anchor = result.capsule().anchor.clone();
    let mut committed = false;
    let revision = if capsule_anchor_token(&old) == Some(result.anchor_token.as_str())
        && old.situation_capsule_digest == result_fingerprint.to_text()
    {
        current
    } else {
        let next = old
            .revision
            .checked_add(1)
            .ok_or_else(|| DeploymentSessionError::Internal("workspace revision".to_owned()))?;
        let mode = if head_anchor == session.current_anchor {
            WorkspaceWriteMode::Advance
        } else {
            WorkspaceWriteMode::Rebase
        };
        let capsule = workspace_capsule(&CapsuleInput {
            session: &session,
            revision: next,
            objective_digest: &old.objective_digest,
            base_anchor: &old.base_anchor,
            orientation: &result,
            previous: Some(&old),
            mode,
        })?;
        let write = WorkspaceWrite {
            expected_head: Some(current.digest()),
            capsule,
            mode,
        };
        committed = true;
        match mode {
            WorkspaceWriteMode::Rebase => {
                journal
                    .store
                    .rebase_workspace(
                        principal,
                        SessionRefresh {
                            expected_session_digest: session.session_digest(),
                            current_anchor: head_anchor,
                            capabilities: session.capabilities.clone(),
                            privacy_scope: session.privacy_scope.clone(),
                        },
                        write,
                        now,
                    )?
                    .result
            }
            WorkspaceWriteMode::Advance => {
                journal
                    .store
                    .publish_workspace(principal, write, now)?
                    .result
            }
        }
    };
    let session = journal.store.session(principal, session_id, now)?;
    journal.commit_pin()?;
    // Cases are bound to the anchor they were opened or rebased at: every open case whose basis
    // is not the session's (new) anchor is listed, never silently carried forward.
    let mut invalidated = invalidated;
    let cases = investigation::visible_cases(&journal.store, &session);
    for case in investigation::stale_case_ids(&cases, &session) {
        invalidated.push(format!(
            "investigation {case} invalidated: its basis anchor is not the session's anchor \
             {}; rebase it (`fss investigate --transition rebase`) before any change",
            result.anchor_token
        ));
    }
    let request_digest = digest_of("fss.reference_session_resume_request.v1", |encoder| {
        request.handoff_id.encode_canonical(encoder);
        request.principal.encode_canonical(encoder);
        head.anchor.encode_canonical(encoder);
    });
    Ok(ResumedSession {
        handoff,
        handoff_publication_root: published.root,
        mission,
        session,
        handed_off,
        revision,
        committed,
        basis,
        result,
        handoff_situation_changed,
        delta,
        items,
        invalidated,
        anchor_moved,
        journal_root: journal.store.committed_root(),
        request_digest,
    })
}

// The fixture seeds synthetic owner facts only to exercise metadata admission. It asserts no
// real plan outcome, and deliberately supplies no plan publication that could be revalidated.
#[cfg(test)]
#[test]
fn narrowed_read_scope_retains_mission_metadata_without_claiming_current_custody()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::agent_session::checkpoint::journal::mission::DurableMissionError;
    use crate::agent_session::mission::MissionError as OwnerMissionError;
    use crate::agent_session::mission::tests::{criterion, facts};
    use fss_core::{ContextAuthority, OperationId, RootAuthoritySpec};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);
    let directory = std::env::temp_dir().join(format!(
        "fss-mission-read-projection-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed),
    ));
    fs::create_dir(&directory)?;
    let root = directory.join("deployment");
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:mission-read-projection".to_owned(),
        operation_id: OperationId::parse("operation:mission-read-projection")?,
        principal: "operator:mission-read-projection".to_owned(),
        capabilities: vec![crate::ADP_REPLAY_ROW_ID.to_owned()],
        deadline: None,
        priority: 10,
        budgets: BudgetVector::ZERO,
        privacy_scope: "privacy:internal".to_owned(),
        retention_scope: "retention:ephemeral".to_owned(),
        anchor_universe: ContentDigest::sha256(b"synthetic read-only mission fixture"),
        generation: 1,
    })?;
    let cx = crate::ReplayCx::from_context_authority(&authority, directory.join("context"))?;
    let deployment = crate::ReferenceDeployment::open(&root, "site:mission-read-projection", &cx)?;
    let opened = open_session(
        &root,
        &OpenSessionRequest {
            mission: "Retain this explicitly synthetic owner history.".to_owned(),
            objective: "Preserve the profile when mutation grants are removed.".to_owned(),
            principal: PrincipalId::parse("principal:mission-read-projection")?,
            view: AgentView::Brief,
            token_budget: 100_000,
        },
    )?;
    let history = DeploymentHistory::read(&root, &OrientLimits::default())?;
    let snapshot = history.snapshot_at(history.head())?;
    let now = evidence_now(&snapshot);
    let mut journal = SessionJournal::open(&root)?;
    let mut selected = criterion(&opened.session)?;
    selected.contract_basis = opened.orientation.capsule().contract_basis.clone();
    selected.mission_record_digest = opened.mission.digest();
    selected.decision_deadline = TimestampNs(now.0 + 100);
    let enrolled =
        journal
            .store
            .register_mission_plan(&opened.session.principal_id, selected.clone(), now)?;
    let mut synthetic = facts(&selected);
    synthetic.evidence_time = now;
    let assessed = journal.store.assess_mission_plan(
        &opened.session.principal_id,
        &opened.session.session_id,
        opened.mission.digest(),
        enrolled.digest(),
        synthetic.clone(),
        now,
    )?;
    assert_eq!(assessed.revision(), 1);
    let read_grants = BTreeSet::from([
        "CAP-AGENT-SESSION-READ-001".to_owned(),
        "CAP-AGENT-SITUATION-READ-001".to_owned(),
    ]);
    let narrowed = journal.store.refresh(
        &opened.session.principal_id,
        &opened.session.session_id,
        SessionRefresh {
            expected_session_digest: opened.session.session_digest(),
            current_anchor: opened.session.current_anchor.clone(),
            capabilities: read_grants,
            privacy_scope: opened.session.privacy_scope.clone(),
        },
        now,
    )?;
    journal.commit_pin()?;
    let before = fs::read(journal.store.path())?;
    let before_pin = fs::read(root.join(SESSIONS_RELPATH).join(SESSION_ROOT_PIN_FILE))?;
    let briefs = session_briefs(&root, &journal.store, &narrowed, &snapshot, now)?;
    let progress = briefs
        .mission_progress
        .as_ref()
        .ok_or("retained mission lost")?;
    assert_eq!(progress.revision, assessed);
    assert!(!progress.current);
    assert!(briefs.supervisions.is_none());
    let oriented = orient_bound(
        None,
        &snapshot,
        narrowed.view,
        &narrowed.principal_id,
        &narrowed.mission_id,
        &narrowed.session_id,
        &OrientLimits::default(),
        briefs,
        &opened.mission,
    )?;
    assert_eq!(
        oriented
            .mission_progress
            .as_ref()
            .ok_or("projected mission lost")?
            .revision,
        assessed
    );
    assert_eq!(
        oriented.objective.source_request_digest,
        selected.digest().to_text()
    );
    assert!(!oriented.objective.success_predicates.is_empty());
    assert!(!oriented.objective.failure_predicates.is_empty());
    assert!(!oriented.objective.stop_conditions.is_empty());
    assert!(oriented.capsule().mission_state.is_none());
    assert_eq!(fs::read(journal.store.path())?, before);
    assert_eq!(
        fs::read(root.join(SESSIONS_RELPATH).join(SESSION_ROOT_PIN_FILE))?,
        before_pin
    );
    assert!(matches!(
        journal.store.assess_mission_plan(
            &narrowed.principal_id,
            &narrowed.session_id,
            opened.mission.digest(),
            assessed.digest(),
            synthetic,
            now,
        ),
        Err(DurableMissionError::Refused(
            OwnerMissionError::Unauthorized
        )),
    ));
    assert_eq!(fs::read(journal.store.path())?, before);
    // Narrowing still cannot reopen an immutable wider workspace. This metadata read does not
    // change that separate boundary or invent an implicit authority-refresh operation.
    assert!(
        journal
            .store
            .workspace_head(&narrowed.principal_id, &narrowed.session_id, now)
            .is_err()
    );
    assert_eq!(fs::read(journal.store.path())?, before);
    // Corrupt authenticated history must remain an error, not a successfully empty profile.
    OpenOptions::new()
        .append(true)
        .open(journal.store.path())?
        .write_all(b"broken-tail")?;
    assert!(matches!(
        session_briefs(&root, &journal.store, &narrowed, &snapshot, now),
        Err(DeploymentSessionError::StoreInvalid(_)),
    ));
    drop(journal);
    drop(deployment);
    fs::remove_dir_all(directory)?;
    Ok(())
}
