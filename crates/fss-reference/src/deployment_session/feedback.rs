#![forbid(unsafe_code)]
//! Advisory, evidence-linked feedback proposals over a deployment root (AOP-013 `feedback`).
//!
//! **Advisory only.** A feedback proposal records that a principal, in a live session at an exact
//! anchor, proposes a correction, adjudication, outcome signal, or learning candidate about one
//! existing target, citing evidence. Recording it never changes evidence, authority, policy,
//! thresholds, models, retention, privacy, identity, or effect state
//! (`AgentFeedbackProposal::ACTIVE_POLICY_MUTATION` is the constant `false`); any change must go
//! through its own validation and activation path.
//!
//! **Grounding.** The target must exist where the proposal claims it does: a published event at
//! the session's anchor, a case visible to the session, an operation in the committed effect
//! journal, or a published plan. A proposal about nothing is refused.
//!
//! **Persistence.** The canonical proposal bytes are published root-last under
//! `<root>/agent/publications/` in a `feedback-<digest>` slot with the rendered public JSON as the
//! only child. The identity is derived from the exact content and anchor, so an identical
//! proposal is an exact retry. A completed own-plan learning capture additionally preserves its
//! exact original feedback across session rebases: current admission and source verification
//! recover the retained request rather than publishing another observation at the new anchor.
//!
//! An explicit `open_case` disposition also asks the existing investigation owner to retain
//! one evidence-linked draft. This creates review state, not a corrected fact or an active policy.
//! The feedback publication survives a downstream case refusal or ambiguous durability boundary.

/// Deterministic feedback-grounded drafts admitted by the native investigation owner.
pub mod case;

use std::collections::BTreeSet;
use std::path::Path;

use fss_core::{
    AgentFeedbackProposal, AgentSession, CanonicalDecode, CanonicalDecoder, CanonicalEncode,
    ContentDigest, ContractError, FeedbackPrivacyClass, FeedbackProposalKind, LedgerAnchor,
    PrincipalId, RequestedDisposition, SessionId,
};
use fss_publication::SlotName;

use super::{
    DeploymentHistory, DeploymentOrientation, DeploymentSessionError, OrientLimits, SessionJournal,
    digest_of, hex, orient_bound, publish_record, read_published,
};
use crate::agent_session::checkpoint::journal::coordination::investigations::InvestigationError;
use crate::agent_session::checkpoint::journal::projection::SessionProjection;

/// Registered advisory-write grant every feedback proposal requires.
pub const CAPABILITY_FEEDBACK: &str = "CAP-AGENT-FEEDBACK-001";
const FEEDBACK_IDENTITY_DOMAIN: &str = "fss.reference_agent_feedback_identity.v1";
/// Most evidence handles one proposal may cite.
pub const MAX_FEEDBACK_EVIDENCE: usize = 256;

/// What a proposal is about.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FeedbackTarget {
    /// A published event.
    Event(String),
    /// An investigation case visible to the session.
    Case(String),
    /// An operation in the committed effect journal.
    Operation(String),
    /// A published plan.
    Plan(String),
}

impl FeedbackTarget {
    /// Registered target-kind spelling.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Event(_) => "event",
            Self::Case(_) => "case",
            Self::Operation(_) => "operation",
            Self::Plan(_) => "plan",
        }
    }

    /// The target identity.
    #[must_use]
    pub fn id(&self) -> &str {
        match self {
            Self::Event(id) | Self::Case(id) | Self::Operation(id) | Self::Plan(id) => id,
        }
    }
}

/// One `feedback` request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FeedbackRequest {
    /// Session whose authority admits the proposal.
    pub session_id: SessionId,
    /// The session's principal.
    pub principal: PrincipalId,
    /// Target of the proposal.
    pub target: FeedbackTarget,
    /// Registered feedback kind.
    pub kind: FeedbackProposalKind,
    /// The proposal statement.
    pub statement: String,
    /// Evidence supporting the statement.
    pub supporting: Vec<ContentDigest>,
    /// Evidence contradicting it.
    pub contradicting: Vec<ContentDigest>,
    /// What the proposer asks to happen next. Explicit native advisory capture/review is
    /// attempted separately after retaining the immutable proposal; activation is never implied.
    pub disposition: RequestedDisposition,
}

/// A published proposal.
#[derive(Debug)]
pub struct PublishedFeedback {
    /// The schema-faithful proposal.
    pub proposal: AgentFeedbackProposal,
    /// Root of its publication.
    pub root: ContentDigest,
    /// The live session.
    pub session: AgentSession,
    /// Session-bound situation as of the session's anchor.
    pub orientation: DeploymentOrientation,
    /// Canonical request digest.
    pub request_digest: ContentDigest,
    /// True when the deployment head lies past the session's anchor.
    pub head_moved: bool,
    /// Captured experience for an explicit own-plan learning disposition.
    pub learning: Option<super::learning::PublishedLearning>,
    /// Learning failed after this exact feedback publication was retained. A transport must
    /// report partial/refused completion and preserve the feedback identity and root.
    pub learning_refusal: Option<DeploymentSessionError>,
    /// Original draft, current native case revision and journal proof for explicit `open_case`.
    pub case: Option<case::OpenedFeedbackCase>,
    /// Case admission, durability/pinning or context projection failed after retaining feedback.
    /// A returned case remains valid evidence of the known completed boundary even when set.
    pub case_refusal: Option<DeploymentSessionError>,
}

fn slot(feedback_id: &str) -> Result<SlotName, DeploymentSessionError> {
    SlotName::parse(&format!(
        "feedback-{}",
        hex(ContentDigest::sha256(feedback_id.as_bytes()))
    ))
    .map_err(|_| DeploymentSessionError::Internal("feedback slot name".to_owned()))
}

fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if u32::from(c) < 0x20 => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The pinned canonical JSON of a target (`{"id":..,"kind":..}`, sorted keys).
#[must_use]
pub fn target_json(target: &FeedbackTarget) -> String {
    format!(
        "{{\"id\":{},\"kind\":{}}}",
        json_string(target.id()),
        json_string(target.kind())
    )
}

fn handles(digests: &[ContentDigest]) -> Vec<String> {
    let mut out: Vec<String> = digests.iter().map(|digest| digest.to_text()).collect();
    out.sort();
    out.dedup();
    out
}

fn feedback_identity(request: &FeedbackRequest, anchor: &LedgerAnchor) -> String {
    let supporting = handles(&request.supporting);
    let contradicting = handles(&request.contradicting);
    let identity = digest_of(FEEDBACK_IDENTITY_DOMAIN, |encoder| {
        request.session_id.encode_canonical(encoder);
        anchor.encode_canonical(encoder);
        encoder.text(&target_json(&request.target));
        encoder.text(request.kind.as_str());
        encoder.text(&request.statement);
        encoder.u32(supporting.len() as u32);
        for handle in &supporting {
            encoder.text(handle);
        }
        encoder.u32(contradicting.len() as u32);
        for handle in &contradicting {
            encoder.text(handle);
        }
        encoder.text(request.disposition.as_str());
    });
    format!(
        "feedback:{}",
        hex(identity).chars().take(32).collect::<String>()
    )
}

fn matches_request(proposal: &AgentFeedbackProposal, request: &FeedbackRequest) -> bool {
    proposal.session_id == request.session_id
        && proposal.principal_id == request.principal
        && proposal.target_json == target_json(&request.target)
        && proposal.kind == request.kind
        && proposal.statement == request.statement
        && proposal.supporting_evidence == handles(&request.supporting)
        && proposal.contradicting_evidence == handles(&request.contradicting)
        && proposal.requested_disposition == request.disposition
        && proposal.privacy_class == FeedbackPrivacyClass::Private
}

fn retain_match(
    recovered: &mut Option<(AgentFeedbackProposal, ContentDigest)>,
    proposal: AgentFeedbackProposal,
    root: ContentDigest,
) -> Result<(), DeploymentSessionError> {
    if let Some((previous, previous_root)) = recovered {
        if *previous_root != root || *previous != proposal {
            return Err(DeploymentSessionError::FeedbackRefused(
                "multiple retained proposals match this learning request; inspect their exact roots before proposing different feedback".to_owned(),
            ));
        }
    } else {
        *recovered = Some((proposal, root));
    }
    Ok(())
}

/// A captured request remains the same request after its session rebases. Discover it only
/// through the bounded, currently admitted learning owner, whose closure verifier authenticates
/// the original workspace, principal, mission, sources and proposal. The ordinary publication
/// check below still requires its original feedback slot; no missing custody is recreated.
fn captured_feedback(
    root: &Path,
    request: &FeedbackRequest,
    session: &AgentSession,
    store: &crate::agent_session::checkpoint::journal::DurableSessionStore,
    now: fss_core::TimestampNs,
) -> Result<Option<(AgentFeedbackProposal, ContentDigest)>, DeploymentSessionError> {
    if request.disposition != RequestedDisposition::CreateLearningProposal
        || !matches!(&request.target, FeedbackTarget::Plan(_))
    {
        return Ok(None);
    }
    let inventory = super::learning::captured_inventory(root, store, session, now)?;
    let unavailable = || {
        DeploymentSessionError::StoreInvalid(
            "the captured feedback no longer has its exact authenticated source closure".to_owned(),
        )
    };
    let mut recovered = None;
    for brief in &inventory.briefs {
        let manifest = inventory
            .objects
            .get(&brief.feedback_root)
            .and_then(|bytes| fss_object::ObjectManifest::from_canonical_bytes(bytes).ok())
            .ok_or_else(unavailable)?;
        let proposal = manifest
            .metadata_digest()
            .and_then(|digest| inventory.objects.get(&digest))
            .and_then(|bytes| decode_proposal(bytes).ok())
            .ok_or_else(unavailable)?;
        if !matches_request(&proposal, request) {
            continue;
        }
        if proposal.feedback_id != feedback_identity(request, &proposal.basis_anchor) {
            return Err(unavailable());
        }
        retain_match(&mut recovered, proposal, brief.feedback_root)?;
    }

    // A missing learning slot must not turn a retained old request into a fresh publication.
    // Derive only this request's slots at this live session's retained workspace anchors. The
    // native workspace owner bounds that history; no unrelated feedback contents are read.
    let recovery = store.recovery_state_for_projection(session, now)?;
    let inspection = fss_publication::inspect(
        root.join(super::PUBLICATIONS_RELPATH),
        super::publication_limits(),
    )?;
    let mut seen = BTreeSet::new();
    for workspace in &recovery.workspace_revisions {
        let capsule = workspace.capsule();
        if capsule.session_id != session.session_id
            || capsule.principal != session.principal_id.as_str()
        {
            continue;
        }
        let id = feedback_identity(request, &capsule.current_anchor);
        if !seen.insert(id.clone()) {
            continue;
        }
        let slot = slot(&id)?;
        if inspection.is_broken_slot(&slot) {
            return Err(unavailable());
        }
        if inspection.root(&slot).is_none() {
            continue;
        }
        let published = read_published(root, &slot)?.ok_or_else(unavailable)?;
        let proposal = decode_proposal(&published.record).map_err(|_| unavailable())?;
        if !matches_request(&proposal, request)
            || proposal.feedback_id != id
            || proposal.basis_anchor != capsule.current_anchor
            || published.children != [ContentDigest::sha256(render_json(&proposal).as_bytes())]
        {
            return Err(unavailable());
        }
        retain_match(&mut recovered, proposal, published.root)?;
    }
    Ok(recovered)
}

const KINDS: [FeedbackProposalKind; 12] = [
    FeedbackProposalKind::Correction,
    FeedbackProposalKind::Adjudication,
    FeedbackProposalKind::Helpful,
    FeedbackProposalKind::Harmful,
    FeedbackProposalKind::MissingEvidence,
    FeedbackProposalKind::BadAffordance,
    FeedbackProposalKind::BadSummary,
    FeedbackProposalKind::AdapterQuirk,
    FeedbackProposalKind::RunbookCandidate,
    FeedbackProposalKind::HardNegativeCandidate,
    FeedbackProposalKind::PolicyCandidate,
    FeedbackProposalKind::ModelCandidate,
];

const DISPOSITIONS: [RequestedDisposition; 6] = [
    RequestedDisposition::RecordOnly,
    RequestedDisposition::CreateLearningProposal,
    RequestedDisposition::OpenCase,
    RequestedDisposition::Requalify,
    RequestedDisposition::Deprecate,
    RequestedDisposition::OperatorReview,
];

const PRIVACY_CLASSES: [FeedbackPrivacyClass; 5] = [
    FeedbackPrivacyClass::Public,
    FeedbackPrivacyClass::Operational,
    FeedbackPrivacyClass::Private,
    FeedbackPrivacyClass::Restricted,
    FeedbackPrivacyClass::SecretReferenceOnly,
];

fn handle_list(decoder: &mut CanonicalDecoder<'_>) -> Result<Vec<String>, ContractError> {
    let count = decoder.u32()? as usize;
    if count > MAX_FEEDBACK_EVIDENCE {
        return Err(ContractError::CountBoundExceeded);
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(decoder.text()?.to_owned());
    }
    Ok(out)
}

/// Decodes exactly the canonical bytes `publish_feedback` publishes (the proposal's
/// `CanonicalEncode` field order), revalidating every field.
pub(super) fn decode_proposal(bytes: &[u8]) -> Result<AgentFeedbackProposal, ContractError> {
    let mut decoder = CanonicalDecoder::new(bytes);
    if decoder.text()? != AgentFeedbackProposal::SCHEMA {
        return Err(ContractError::DigestMismatch);
    }
    let feedback_id = decoder.text()?.to_owned();
    let principal_id = PrincipalId::parse(decoder.text()?)?;
    let session_id = SessionId::decode_canonical(&mut decoder)?;
    let basis_anchor = LedgerAnchor::decode_canonical(&mut decoder)?;
    let target = decoder.text()?.to_owned();
    let kind_text = decoder.text()?;
    let kind = KINDS
        .into_iter()
        .find(|kind| kind.as_str() == kind_text)
        .ok_or(ContractError::DigestMismatch)?;
    let statement = decoder.text()?.to_owned();
    let supporting = handle_list(&mut decoder)?;
    let contradicting = handle_list(&mut decoder)?;
    let disposition_text = decoder.text()?;
    let disposition = DISPOSITIONS
        .into_iter()
        .find(|disposition| disposition.as_str() == disposition_text)
        .ok_or(ContractError::DigestMismatch)?;
    let privacy_text = decoder.text()?;
    let privacy = PRIVACY_CLASSES
        .into_iter()
        .find(|privacy| privacy.as_str() == privacy_text)
        .ok_or(ContractError::DigestMismatch)?;
    let created_at_ns = decoder.i128()?;
    if decoder.bool()? != AgentFeedbackProposal::ACTIVE_POLICY_MUTATION {
        return Err(ContractError::DigestMismatch);
    }
    decoder.ensure_finished()?;
    let proposal = AgentFeedbackProposal::new(
        feedback_id,
        principal_id,
        session_id,
        basis_anchor,
        target,
        kind,
        statement,
        supporting,
        contradicting,
        disposition,
        privacy,
        created_at_ns,
    )?;
    if proposal.try_canonical_bytes()? != bytes {
        return Err(ContractError::DigestMismatch);
    }
    Ok(proposal)
}

/// Validates the target against the deployment and publishes the proposal (AOP-013).
pub fn publish_feedback(
    root: impl super::SessionRoot,
    request: &FeedbackRequest,
) -> Result<PublishedFeedback, DeploymentSessionError> {
    let context = root.session_context();
    let root = context.root();
    if request.disposition == RequestedDisposition::CreateLearningProposal
        && matches!(&request.target, FeedbackTarget::Plan(_))
        && request.statement.len() > super::learning::MAX_LEARNING_STATEMENT_BYTES
    {
        return Err(DeploymentSessionError::FeedbackRefused(
            "learning statements must be at most 8192 bytes; no feedback was published".to_owned(),
        ));
    }
    let total = request.supporting.len() + request.contradicting.len();
    if total == 0 || total > MAX_FEEDBACK_EVIDENCE {
        return Err(DeploymentSessionError::FeedbackRefused(format!(
            "a proposal must cite 1..={MAX_FEEDBACK_EVIDENCE} evidence handles"
        )));
    }
    if request.statement.is_empty() || request.statement.len() > 16_384 {
        return Err(DeploymentSessionError::FeedbackRefused(
            "the statement must be 1..=16384 bytes".to_owned(),
        ));
    }
    let limits = OrientLimits::default();
    let history = DeploymentHistory::read(root, &limits)?;
    let head = history.snapshot_at(history.head())?;
    let now = context.now(&head, &request.principal)?;
    let mut journal = SessionJournal::open(root)?;
    let position = super::session_position(
        &mut journal,
        &history,
        &request.principal,
        &request.session_id,
        now,
    )?;
    let session = position.session.clone();
    if !session.capabilities.contains(CAPABILITY_FEEDBACK) {
        journal.commit_pin()?;
        return Err(DeploymentSessionError::FeedbackDenied);
    }
    let cases = super::investigation::visible_cases(&journal.store, &session);
    let grounded = match &request.target {
        FeedbackTarget::Event(id) => position
            .snapshot
            .events
            .iter()
            .any(|retained| retained.event.event_id.as_str() == id),
        FeedbackTarget::Case(id) => cases
            .iter()
            .any(|case| case.record().investigation_id == *id),
        FeedbackTarget::Operation(id) => head
            .operations
            .iter()
            .any(|operation| operation.intent.operation_id.as_str() == id),
        FeedbackTarget::Plan(id) => super::plan::read_plan(root, id).is_ok(),
    };
    if !grounded {
        journal.commit_pin()?;
        return Err(match request.target {
            FeedbackTarget::Case(_) => {
                DeploymentSessionError::CaseRefused(InvestigationError::Unavailable)
            }
            _ => DeploymentSessionError::FeedbackRefused(format!(
                "no {} `{}` exists where this session can see it",
                request.target.kind(),
                request.target.id()
            )),
        });
    }
    let orientation = orient_bound(
        Some((root, &head)),
        &position.snapshot,
        session.view,
        &session.principal_id,
        &session.mission_id,
        &session.session_id,
        &limits,
        super::session_briefs(root, &journal.store, &session, &position.snapshot, now)?,
        &super::mission_for_workspace(root, &session, &position.workspace)?,
    )?;
    journal.commit_pin()?;
    // Hold the admitted session lock through source validation and any advisory capture.
    let (mut proposal, retained_root) =
        match captured_feedback(root, request, &session, &journal.store, now)? {
            Some((proposal, retained_root)) => (proposal, Some(retained_root)),
            None => (
                // The identity remains anchor-bound. Live creation uses admitted runtime
                // time so a review deadline over historical evidence starts with this request.
                AgentFeedbackProposal::new(
                    feedback_identity(request, &session.current_anchor),
                    session.principal_id.clone(),
                    session.session_id.clone(),
                    session.current_anchor.clone(),
                    target_json(&request.target),
                    request.kind,
                    request.statement.clone(),
                    handles(&request.supporting),
                    handles(&request.contradicting),
                    request.disposition,
                    FeedbackPrivacyClass::Private,
                    if context.is_runtime() {
                        now.0
                    } else {
                        orientation.capsule().created_at.0.max(0)
                    },
                )?,
                None,
            ),
        };
    let feedback_id = proposal.feedback_id.clone();
    let slot = slot(&feedback_id)?;
    let existing = read_published(root, &slot)?;
    if context.is_runtime()
        && retained_root.is_none()
        && let Some(existing) = &existing
    {
        // Time is deliberately absent from the frozen request identity. Recover only the
        // original creation time, then compare the complete canonical record below: elapsed
        // time cannot renew a review deadline or mask a different occupied-slot intent.
        let original = decode_proposal(&existing.record).map_err(|_| {
            DeploymentSessionError::FeedbackRefused(
                "the retained proposal is not a canonical feedback record".to_owned(),
            )
        })?;
        if original.created_at_ns > now.0 {
            return Err(DeploymentSessionError::FeedbackRefused(
                "the retained proposal was created after the admitted runtime time".to_owned(),
            ));
        }
        proposal.created_at_ns = original.created_at_ns;
    }
    let record = proposal.try_canonical_bytes()?;
    let published_root = match existing {
        Some(existing)
            if existing.record == record
                && retained_root.is_none_or(|expected| expected == existing.root) =>
        {
            existing.root
        }
        Some(_) => {
            return Err(DeploymentSessionError::FeedbackRefused(
                "a different proposal is already published under this identity".to_owned(),
            ));
        }
        None if retained_root.is_some() => {
            return Err(DeploymentSessionError::StoreInvalid(
                "the captured request's original feedback publication is missing; no replacement was published".to_owned(),
            ));
        }
        None => {
            publish_record(
                root,
                &slot,
                "agent-feedback",
                &record,
                &[render_json(&proposal).into_bytes()],
                None,
            )?
            .root
        }
    };
    let request_digest = digest_of("fss.reference_agent_feedback_request.v1", |encoder| {
        encoder.text(&feedback_id);
        head.anchor.encode_canonical(encoder);
    });
    let mut published = PublishedFeedback {
        proposal,
        root: published_root,
        session,
        orientation,
        request_digest,
        head_moved: position.head_moved,
        learning: None,
        learning_refusal: None,
        case: None,
        case_refusal: None,
    };
    if request.disposition == RequestedDisposition::CreateLearningProposal
        && matches!(&request.target, FeedbackTarget::Plan(_))
    {
        match super::learning::capture(
            super::learning::CaptureContext {
                root,
                history: &history,
                head: &head,
            },
            request,
            &published,
            &position,
            &mut journal.store,
            now,
        ) {
            Ok(learning) => {
                published.learning = Some(learning);
                // The new capture is now retained advisory context. Project it over the exact
                // admitted position before responding, so the first result and a cold exact
                // retry carry the same context without advancing or rebasing the workspace.
                let refreshed = super::session_briefs(
                    root,
                    &journal.store,
                    &published.session,
                    &position.snapshot,
                    now,
                )
                .and_then(|briefs| {
                    let mission = super::mission_for_workspace(
                        root,
                        &published.session,
                        &position.workspace,
                    )?;
                    orient_bound(
                        Some((root, &head)),
                        &position.snapshot,
                        published.session.view,
                        &published.session.principal_id,
                        &published.session.mission_id,
                        &published.session.session_id,
                        &limits,
                        briefs,
                        &mission,
                    )
                });
                match refreshed {
                    Ok(orientation) => published.orientation = orientation,
                    // Keep both immutable publication identities if downstream context
                    // projection fails; the response can report this exact partial boundary.
                    Err(error) => published.learning_refusal = Some(error),
                }
            }
            Err(error) => published.learning_refusal = Some(error),
        }
    }
    if request.disposition == RequestedDisposition::OpenCase {
        match case::open(root, request, &published, &position, &mut journal, now) {
            Ok(opened) => {
                // Native command completion is already known. Preserve its exact revision and
                // journal receipt even if pinning or the following projection cannot complete.
                published.case = Some(opened);
                let refreshed = journal.commit_pin().and_then(|()| {
                    super::session_briefs(
                        root,
                        &journal.store,
                        &published.session,
                        &position.snapshot,
                        now,
                    )
                    .and_then(|briefs| {
                        let mission = super::mission_for_workspace(
                            root,
                            &published.session,
                            &position.workspace,
                        )?;
                        orient_bound(
                            Some((root, &head)),
                            &position.snapshot,
                            published.session.view,
                            &published.session.principal_id,
                            &published.session.mission_id,
                            &published.session.session_id,
                            &limits,
                            briefs,
                            &mission,
                        )
                    })
                });
                match refreshed {
                    Ok(orientation) => published.orientation = orientation,
                    Err(error) => published.case_refusal = Some(error),
                }
            }
            Err(error @ DeploymentSessionError::CaseRefused(_)) => {
                // A typed case refusal can still commit session-clock observations. Seal that
                // known journal boundary; a pin failure takes precedence over the typed refusal.
                published.case_refusal = Some(match journal.commit_pin() {
                    Ok(()) => error,
                    Err(pin_error) => pin_error,
                });
            }
            // A durability failure can fence the journal after an ambiguous append. Do not try
            // to pin it as if the command were known to have failed without changing the store.
            Err(error) => published.case_refusal = Some(error),
        }
    }
    drop(journal);
    Ok(published)
}

/// The public `fss.agent_feedback_proposal.v1` rendering (published beside the record). The
/// contract basis and anchor are rendered by the caller's JSON helpers; this reference rendering
/// is the minimal self-describing projection retained with the record.
#[must_use]
pub fn render_json(proposal: &AgentFeedbackProposal) -> String {
    let list = |values: &[String]| {
        format!(
            "[{}]",
            values
                .iter()
                .map(|value| json_string(value))
                .collect::<Vec<_>>()
                .join(",")
        )
    };
    format!(
        "{{\"schema\":{},\"feedbackId\":{},\"principalId\":{},\"sessionId\":{},\"target\":{},\
         \"kind\":{},\"statement\":{},\"supportingEvidence\":{},\"contradictingEvidence\":{},\
         \"requestedDisposition\":{},\"privacyClass\":{},\"createdAtNs\":{},\
         \"activePolicyMutation\":false}}",
        json_string(AgentFeedbackProposal::SCHEMA),
        json_string(&proposal.feedback_id),
        json_string(proposal.principal_id.as_str()),
        json_string(proposal.session_id.as_str()),
        proposal.target_json,
        json_string(proposal.kind.as_str()),
        json_string(&proposal.statement),
        list(&proposal.supporting_evidence),
        list(&proposal.contradicting_evidence),
        json_string(proposal.requested_disposition.as_str()),
        json_string(proposal.privacy_class.as_str()),
        proposal.created_at_ns.max(0)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn published_proposals_decode_exactly() -> Result<(), ContractError> {
        let proposal = AgentFeedbackProposal::new(
            "feedback:00",
            PrincipalId::parse("principal:local-operator")?,
            SessionId::parse("session:a")?,
            LedgerAnchor::genesis("site:feedback"),
            target_json(&FeedbackTarget::Event("event:a".to_owned())),
            FeedbackProposalKind::Adjudication,
            "A delivery driver, not an intruder.",
            vec![ContentDigest::sha256(b"support").to_text()],
            vec![ContentDigest::sha256(b"contra").to_text()],
            RequestedDisposition::CreateLearningProposal,
            FeedbackPrivacyClass::Private,
            42,
        )?;
        let bytes = proposal.try_canonical_bytes()?;
        assert_eq!(decode_proposal(&bytes)?, proposal);
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(decode_proposal(&trailing).is_err());
        assert!(decode_proposal(&bytes[..bytes.len() - 1]).is_err());
        Ok(())
    }
}
