#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Immutable operational memory curation, supersession, retirement, revival, and hygiene auditing
//! (`FSS-173`, `fss-x4a.23.23`, `WP-170`, `docs/deep-dives/EIDETIC_ENGINE_CLI.md` §4, §8, §9).
//!
//! Enforces strict **propose -> review/validate -> apply** curation semantics with ZERO silent
//! mutation, ZERO silent deletion of historical memories, ZERO self-approval for high-impact
//! transitions, and ZERO capability or policy authority escalation:
//!
//! - **Explicit immutable curation lifecycle:** every transition (`PromoteCandidate`, `Supersede`,
//!   `Retire`, `Revive`, `Quarantine`, `ReconcileIndeterminate`) starts as a `Proposed` record,
//!   must pass explicit `review_proposal` (`ReviewedApproved` vs `ReviewedRejected`), and only
//!   mutates [`OperationalMemoryStore`] row state via `apply_proposal`, appending a hash-chained
//!   [`CurationAuditEntry`] to the immutable [`CurationLedger`].
//! - **Evidence & trauma-guard gating:** `PromoteCandidate` requires non-invalidated backing
//!   evidence (`verify_acceptance_backing`) AND trauma-guard clearance (`!blocks_auto_promotion`).
//!   `Supersede` preserves the older row as `Superseded` while linking the newer replacement via
//!   `MemoryEdgeKind::Supersedes`.
//! - **Read-only revival predicate checking (`evaluate_revival_predicates`):** inspects `Retired`
//!   rows against observed revival signals without mutating any state; actual `Revive` requires a
//!   matched predicate, revalidation evidence digest, review approval, and a recorded `RevivedBy`
//!   evidence edge!
//! - **Read-only memory hygiene auditing (`audit_memory_hygiene`):** continuously surfaces—never
//!   silently rewrites—unsupported high-confidence rows, stale epochs, unadjudicated
//!   contradictions, duplicate active statements, procedural rules lacking outcome feedback,
//!   privacy-scope laundering relative to source edges, expired TTLs, and pending `Indeterminate`
//!   rows.
//! - **Durable `FSS-109` journal codec (`FSSCUR01` v1):** checksummed binary serialization with
//!   full hash-chain integrity verification on decode.

use std::collections::{BTreeMap, BTreeSet};

use fss_core::durable::{DurableError, DurableFormat};
use fss_core::{
    CanonicalDecoder, CanonicalEncoder, ContentDigest, DigestAlgorithm, KnowledgeState, TimestampNs,
};

use crate::memory::{
    MAX_MEMORY_ID_BYTES, MAX_MEMORY_STATEMENT_BYTES, MemoryEdgeKind, MemoryError,
    MemoryEvidenceEdge, MemoryEvidenceEdgeDraft, MemoryLevel, MemoryLifecycleState, MemoryRow,
    OperationalMemoryStore,
};
use crate::memory_guard::TraumaGuardLedger;

/// Durable binary magic for serialized [`CurationLedger`] audit journals (`FSS-109`).
pub const CURATION_LEDGER_MAGIC: [u8; 8] = *b"FSSCUR01";
/// Supported durable format version for [`CurationLedger`].
pub const CURATION_LEDGER_VERSION: u32 = 1;
/// Internal canonical digest domain for [`CurationAuditEntry`].
pub const CURATION_AUDIT_DIGEST_DOMAIN: &str = "operational_memory_curation_audit.v1";
/// Hard ceiling on proposals retained in one [`CurationLedger`].
pub const MAX_CURATION_PROPOSALS: usize = 4096;
/// Hard ceiling on applied audit entries retained in one [`CurationLedger`].
pub const MAX_CURATION_AUDIT_ENTRIES: usize = 8192;
/// Hard ceiling on serialized [`CurationLedger`] wire bytes (2 MiB).
pub const MAX_CURATION_WIRE_BYTES: usize = 2 * 1024 * 1024;
/// Confidence threshold (bps) above which an unsupported row is flagged by hygiene audit.
pub const UNSUPPORTED_HIGH_CONFIDENCE_THRESHOLD_BPS: u16 = 6_000;

/// Closed taxonomy of immutable operational memory curation transitions (`FSS-173`).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CurationTransitionKind {
    /// Promote `Staged` or `Provisional` candidate to `Accepted` (requires backing + trauma pass).
    PromoteCandidate = 1,
    /// Mark an active/historical row `Superseded` by a verified newer `replacement_memory_id`.
    Supersede = 2,
    /// Retire an active row to `Retired` without deleting history or revival predicates.
    Retire = 3,
    /// Reinstate a `Retired` row to `Revived` after matching a revival predicate + revalidation.
    Revive = 4,
    /// Isolate a faulty/tainted row to `Quarantined`.
    Quarantine = 5,
    /// Reconcile an `Indeterminate` row to `Accepted` (backed) or `Retired` (unconfirmed).
    ReconcileIndeterminate = 6,
}

impl CurationTransitionKind {
    /// Stable canonical lowercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PromoteCandidate => "promote_candidate",
            Self::Supersede => "supersede",
            Self::Retire => "retire",
            Self::Revive => "revive",
            Self::Quarantine => "quarantine",
            Self::ReconcileIndeterminate => "reconcile_indeterminate",
        }
    }

    fn from_tag(tag: u8) -> Result<Self, MemoryError> {
        match tag {
            1 => Ok(Self::PromoteCandidate),
            2 => Ok(Self::Supersede),
            3 => Ok(Self::Retire),
            4 => Ok(Self::Revive),
            5 => Ok(Self::Quarantine),
            6 => Ok(Self::ReconcileIndeterminate),
            other => Err(MemoryError::MalformedWire(format!(
                "unknown CurationTransitionKind tag {other}"
            ))),
        }
    }
}

/// Distinct, non-flattened lifecycle status of one curation proposal.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CurationProposalStatus {
    /// Submitted for review; has NOT altered operational memory state.
    Proposed = 1,
    /// Explicitly approved by an authorized reviewer; eligible for `apply_proposal`.
    ReviewedApproved = 2,
    /// Explicitly rejected by a reviewer; terminal refusal (cannot be applied).
    ReviewedRejected = 3,
    /// Applied to the operational memory store with a hash-chained audit entry.
    Applied = 4,
    /// Cancelled cleanly before application.
    Cancelled = 5,
    /// Indeterminate application outcome; requires explicit reconciliation before retrying.
    Indeterminate = 6,
}

impl CurationProposalStatus {
    /// Stable canonical lowercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Proposed => "proposed",
            Self::ReviewedApproved => "reviewed_approved",
            Self::ReviewedRejected => "reviewed_rejected",
            Self::Applied => "applied",
            Self::Cancelled => "cancelled",
            Self::Indeterminate => "indeterminate",
        }
    }
}

/// Policy knobs governing two-party review separation and evidence requirements.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CurationPolicy {
    /// Require `reviewer_principal != proposer_principal` on `Procedural` promotions and `Revive`.
    pub require_distinct_reviewer_for_high_impact: bool,
    /// Minimum independent `SupportedBy` failure domains required to promote a `Procedural` rule.
    pub min_procedural_support_domains: usize,
    /// Minimum independent `SupportedBy` failure domains required for non-procedural promotion.
    pub min_standard_support_domains: usize,
}

impl Default for CurationPolicy {
    fn default() -> Self {
        Self {
            require_distinct_reviewer_for_high_impact: true,
            min_procedural_support_domains: 2,
            min_standard_support_domains: 1,
        }
    }
}

/// Proposed operational memory curation transition awaiting review & application.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CurationProposal {
    /// Stable unique proposal identifier.
    pub proposal_id: String,
    /// Transition kind.
    pub kind: CurationTransitionKind,
    /// Site boundary matching `target_memory_id`.
    pub site_id: String,
    /// Target memory row identifier.
    pub target_memory_id: String,
    /// Required for `Supersede`: newer replacement memory row ID in the same site.
    pub replacement_memory_id: Option<String>,
    /// Required for `Revive`: exact revival predicate string that matched.
    pub matched_revival_predicate: Option<String>,
    /// Target state for `ReconcileIndeterminate` (`Some(Accepted)` or `Some(Retired)`).
    pub reconcile_target_state: Option<MemoryLifecycleState>,
    /// Non-zero SHA-256 digest of backing validation/revalidation/reconciliation evidence.
    pub validation_evidence_digest: ContentDigest,
    /// Proposer principal identity.
    pub proposer_principal: String,
    /// Bounded justification text (zero secrets).
    pub rationale: String,
    /// Expected store anchor commit sequence at proposal creation.
    pub proposed_anchor_seq: u64,
    /// Proposal creation timestamp (ns).
    pub proposed_at: TimestampNs,
    /// Current distinct status (`Proposed`, `ReviewedApproved`, etc.).
    pub status: CurationProposalStatus,
    /// Reviewer principal once reviewed.
    pub reviewer_principal: Option<String>,
    /// Reviewer decision note once reviewed.
    pub review_note: Option<String>,
    /// Review timestamp once reviewed.
    pub reviewed_at: Option<TimestampNs>,
}

/// Draft input for submitting a [`CurationProposal`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CurationProposalDraft {
    /// Stable proposal ID.
    pub proposal_id: String,
    /// Transition kind.
    pub kind: CurationTransitionKind,
    /// Site boundary.
    pub site_id: String,
    /// Target memory row ID.
    pub target_memory_id: String,
    /// Replacement row ID (`Supersede` only).
    pub replacement_memory_id: Option<String>,
    /// Matched revival predicate (`Revive` only).
    pub matched_revival_predicate: Option<String>,
    /// Reconcile target state (`ReconcileIndeterminate` only: `Accepted` or `Retired`).
    pub reconcile_target_state: Option<MemoryLifecycleState>,
    /// Non-zero SHA-256 evidence digest justifying this transition.
    pub validation_evidence_digest: ContentDigest,
    /// Proposer principal.
    pub proposer_principal: String,
    /// Bounded rationale.
    pub rationale: String,
    /// Proposal timestamp (ns).
    pub proposed_at: TimestampNs,
}

/// Immutable, hash-chained audit entry emitted for EVERY applied curation transition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CurationAuditEntry {
    /// Strictly monotonic 1-based audit sequence number.
    pub sequence: u64,
    /// SHA-256 digest of the preceding audit entry (`[0; 32]` for sequence 1).
    pub prev_entry_digest: ContentDigest,
    /// Proposal identifier that authorized this transition.
    pub proposal_id: String,
    /// Transition kind applied.
    pub kind: CurationTransitionKind,
    /// Site boundary.
    pub site_id: String,
    /// Target memory row identifier.
    pub target_memory_id: String,
    /// Optional replacement memory row identifier (`Supersede`).
    pub replacement_memory_id: Option<String>,
    /// Optional matched revival predicate (`Revive`).
    pub matched_revival_predicate: Option<String>,
    /// State BEFORE transition.
    pub from_state: MemoryLifecycleState,
    /// State AFTER transition.
    pub to_state: MemoryLifecycleState,
    /// Resulting row digest after transition.
    pub new_row_digest: ContentDigest,
    /// Backing validation/revalidation evidence digest.
    pub validation_evidence_digest: ContentDigest,
    /// Proposer principal.
    pub proposer_principal: String,
    /// Reviewer principal who approved the proposal.
    pub reviewer_principal: String,
    /// Applier principal who executed `apply_proposal`.
    pub applier_principal: String,
    /// Ledger anchor commit sequence when applied.
    pub anchor_seq: u64,
    /// Ledger anchor state root when applied.
    pub anchor_state_root: ContentDigest,
    /// Timestamp when applied (ns).
    pub applied_at: TimestampNs,
    /// Invariant: ALWAYS `false` (curation never grants effect authority).
    pub grants_effect_authority: bool,
    /// Invariant: ALWAYS `false` (curation never mutates policy or canonical observations).
    pub mutates_policy_or_truth: bool,
    /// Domain-separated SHA-256 commitment over all fields above.
    pub entry_digest: ContentDigest,
}

/// Observed external/operational signals evaluated READ-ONLY against `Retired` rows' revival
/// predicates (`docs/deep-dives/EIDETIC_ENGINE_CLI.md` §8).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ObservedRevivalSignals {
    /// Exact predicate tokens currently observed true (e.g. `"firmware_generation_changed"`,
    /// `"camera_pose_restored"`, `"zone_became_observable"`, `"deferred_migration_completed"`).
    pub active_predicates: BTreeSet<String>,
}

/// One read-only revival candidate surfaced by [`evaluate_revival_predicates`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RevivalCandidate {
    /// Stable retired memory ID.
    pub memory_id: String,
    /// Exact revival predicates from the row that matched `ObservedRevivalSignals`.
    pub matched_predicates: Vec<String>,
    /// Always `true`: reinstating requires an explicit `Revive` proposal + review + revalidation.
    pub requires_revalidation_transition: bool,
}

/// Memory debt category reported (NEVER silently mutated!) by [`audit_memory_hygiene`]
/// (`docs/deep-dives/EIDETIC_ENGINE_CLI.md` §9).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum HygieneFindingKind {
    /// High-confidence row (`>= 6_000 bps`) lacking independent active `SupportedBy` evidence.
    UnsupportedHighConfidence,
    /// Active row's policy/privacy epoch trails the current anchor or is marked `KnowledgeState::Stale`.
    StaleApplicabilityEpoch,
    /// Active row has an active `ContradictedBy` edge without supersession adjudication.
    UnadjudicatedContradiction,
    /// Duplicate normalized statement across two active rows in the same site.
    DuplicateActiveStatement,
    /// Procedural runbook row has zero recorded helpful or harmful outcome feedback.
    ProceduralWithoutOutcomeFeedback,
    /// Row's `privacy_class` is broader (less restrictive) than a backing source edge permits.
    PrivacyScopeExceedsSourceEdge,
    /// Active row has exceeded its `privacy_ttl_until_ns` cutoff.
    ExpiredPrivacyTtlStillActive,
    /// Row is stuck in `MemoryLifecycleState::Indeterminate` awaiting reconciliation.
    IndeterminatePendingReconciliation,
}

/// One read-only hygiene debt finding.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemoryHygieneFinding {
    /// Category of hygiene debt.
    pub kind: HygieneFindingKind,
    /// Affected memory identifier.
    pub memory_id: String,
    /// Concise deterministic diagnostic description.
    pub detail: String,
}

/// Complete read-only memory hygiene report (`mutated_store == false` ALWAYS!).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemoryHygieneReport {
    /// Site boundary audited.
    pub site_id: String,
    /// Number of rows inspected within `site_id`.
    pub rows_inspected: usize,
    /// Sorted list of debt findings.
    pub findings: Vec<MemoryHygieneFinding>,
    /// Integer hygiene score in basis points (`10_000` = zero debt; decremented per finding).
    pub hygiene_score_bps: u16,
    /// Invariant: ALWAYS `false` (hygiene audit reports debt, NEVER silently fixes!).
    pub mutated_store: bool,
}

fn zero_digest() -> ContentDigest {
    ContentDigest::new(DigestAlgorithm::Sha256, [0_u8; 32])
}

fn validate_id(field: &'static str, raw: &str) -> Result<(), MemoryError> {
    if raw.is_empty()
        || raw.len() > MAX_MEMORY_ID_BYTES
        || raw != raw.trim()
        || raw.bytes().any(|b| b < 0x21 || b == 0x7f)
    {
        return Err(MemoryError::InvalidInput(format!(
            "{field} must be 1..={MAX_MEMORY_ID_BYTES} printable non-whitespace bytes"
        )));
    }
    Ok(())
}

fn validate_text(field: &'static str, raw: &str) -> Result<(), MemoryError> {
    if raw.trim().is_empty()
        || raw.len() > MAX_MEMORY_STATEMENT_BYTES
        || raw
            .bytes()
            .any(|b| (b < 0x20 && b != b'\n' && b != b'\t') || b == 0x7f)
    {
        return Err(MemoryError::InvalidInput(format!(
            "{field} must be 1..={MAX_MEMORY_STATEMENT_BYTES} clean UTF-8 bytes"
        )));
    }
    Ok(())
}

fn validate_nonzero_sha256(field: &'static str, d: ContentDigest) -> Result<(), MemoryError> {
    if d.algorithm() != DigestAlgorithm::Sha256 || d.bytes() == [0_u8; 32] {
        return Err(MemoryError::InvalidInput(format!(
            "{field} must be a non-zero SHA-256 digest"
        )));
    }
    Ok(())
}

impl CurationAuditEntry {
    fn encode_body(&self, enc: &mut CanonicalEncoder) {
        enc.u64(self.sequence);
        enc.digest(self.prev_entry_digest);
        enc.text(&self.proposal_id);
        enc.u8(self.kind as u8);
        enc.text(&self.site_id);
        enc.text(&self.target_memory_id);
        match &self.replacement_memory_id {
            Some(r) => {
                enc.bool(true);
                enc.text(r);
            }
            None => enc.bool(false),
        }
        match &self.matched_revival_predicate {
            Some(p) => {
                enc.bool(true);
                enc.text(p);
            }
            None => enc.bool(false),
        }
        enc.u8(self.from_state as u8);
        enc.u8(self.to_state as u8);
        enc.digest(self.new_row_digest);
        enc.digest(self.validation_evidence_digest);
        enc.text(&self.proposer_principal);
        enc.text(&self.reviewer_principal);
        enc.text(&self.applier_principal);
        enc.u64(self.anchor_seq);
        enc.digest(self.anchor_state_root);
        enc.i128(self.applied_at.0);
        enc.bool(self.grants_effect_authority);
        enc.bool(self.mutates_policy_or_truth);
    }

    fn decode_body(dec: &mut CanonicalDecoder<'_>) -> Result<Self, MemoryError> {
        let map_e = |e: fss_core::ContractError| MemoryError::MalformedWire(e.to_string());
        let sequence = dec.u64().map_err(map_e)?;
        let prev_entry_digest = dec.digest().map_err(map_e)?;
        let proposal_id = dec.text().map_err(map_e)?.to_owned();
        validate_id("proposal_id", &proposal_id)?;
        let kind = CurationTransitionKind::from_tag(dec.u8().map_err(map_e)?)?;
        let site_id = dec.text().map_err(map_e)?.to_owned();
        validate_id("site_id", &site_id)?;
        let target_memory_id = dec.text().map_err(map_e)?.to_owned();
        validate_id("target_memory_id", &target_memory_id)?;
        let replacement_memory_id = if dec.bool().map_err(map_e)? {
            let r = dec.text().map_err(map_e)?.to_owned();
            validate_id("replacement_memory_id", &r)?;
            Some(r)
        } else {
            None
        };
        let matched_revival_predicate = if dec.bool().map_err(map_e)? {
            let p = dec.text().map_err(map_e)?.to_owned();
            validate_id("matched_revival_predicate", &p)?;
            Some(p)
        } else {
            None
        };
        let from_state = decode_lifecycle_tag(dec.u8().map_err(map_e)?)?;
        let to_state = decode_lifecycle_tag(dec.u8().map_err(map_e)?)?;
        let new_row_digest = dec.digest().map_err(map_e)?;
        let validation_evidence_digest = dec.digest().map_err(map_e)?;
        validate_nonzero_sha256("validation_evidence_digest", validation_evidence_digest)?;
        let proposer_principal = dec.text().map_err(map_e)?.to_owned();
        validate_id("proposer_principal", &proposer_principal)?;
        let reviewer_principal = dec.text().map_err(map_e)?.to_owned();
        validate_id("reviewer_principal", &reviewer_principal)?;
        let applier_principal = dec.text().map_err(map_e)?.to_owned();
        validate_id("applier_principal", &applier_principal)?;
        let anchor_seq = dec.u64().map_err(map_e)?;
        let anchor_state_root = dec.digest().map_err(map_e)?;
        let applied_at = TimestampNs(dec.i128().map_err(map_e)?);
        let grants_effect_authority = dec.bool().map_err(map_e)?;
        let mutates_policy_or_truth = dec.bool().map_err(map_e)?;
        if grants_effect_authority || mutates_policy_or_truth {
            return Err(MemoryError::AuthorityRefused(
                "INV-035/080: decoded curation audit entry illegally claimed effect/policy authority"
                    .to_owned(),
            ));
        }
        let entry_digest = dec.digest().map_err(map_e)?;

        let entry = Self {
            sequence,
            prev_entry_digest,
            proposal_id,
            kind,
            site_id,
            target_memory_id,
            replacement_memory_id,
            matched_revival_predicate,
            from_state,
            to_state,
            new_row_digest,
            validation_evidence_digest,
            proposer_principal,
            reviewer_principal,
            applier_principal,
            anchor_seq,
            anchor_state_root,
            applied_at,
            grants_effect_authority,
            mutates_policy_or_truth,
            entry_digest,
        };
        let recomputed = entry.compute_digest()?;
        if recomputed != entry.entry_digest {
            return Err(MemoryError::Durable(DurableError::ChecksumMismatch {
                expected: entry.entry_digest,
                actual: recomputed,
            }));
        }
        Ok(entry)
    }

    /// Recomputes the domain-separated SHA-256 digest of this audit entry.
    pub fn compute_digest(&self) -> Result<ContentDigest, MemoryError> {
        let mut enc = CanonicalEncoder::new();
        enc.text(CURATION_AUDIT_DIGEST_DOMAIN);
        self.encode_body(&mut enc);
        let bytes = enc
            .finish_checked()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        Ok(ContentDigest::sha256(&bytes))
    }
}

fn decode_lifecycle_tag(tag: u8) -> Result<MemoryLifecycleState, MemoryError> {
    match tag {
        1 => Ok(MemoryLifecycleState::Staged),
        2 => Ok(MemoryLifecycleState::Accepted),
        3 => Ok(MemoryLifecycleState::Provisional),
        4 => Ok(MemoryLifecycleState::Derived),
        5 => Ok(MemoryLifecycleState::Superseded),
        6 => Ok(MemoryLifecycleState::Retired),
        7 => Ok(MemoryLifecycleState::Revived),
        8 => Ok(MemoryLifecycleState::Quarantined),
        9 => Ok(MemoryLifecycleState::Cancelled),
        10 => Ok(MemoryLifecycleState::Failed),
        11 => Ok(MemoryLifecycleState::Indeterminate),
        other => Err(MemoryError::MalformedWire(format!(
            "unknown MemoryLifecycleState tag {other}"
        ))),
    }
}

/// Read-only revival predicate evaluator (`EIDETIC_ENGINE_CLI.md` §8).
/// Never mutates `store` or records any transition!
#[must_use]
pub fn evaluate_revival_predicates(
    store: &OperationalMemoryStore,
    site_id: &str,
    signals: &ObservedRevivalSignals,
) -> Vec<RevivalCandidate> {
    let mut out = Vec::new();
    for row in store.rows_iter() {
        if row.scope.site_id != site_id || row.state != MemoryLifecycleState::Retired {
            continue;
        }
        let matched: Vec<String> = row
            .revival_conditions
            .iter()
            .filter(|cond| signals.active_predicates.contains(*cond))
            .cloned()
            .collect();
        if !matched.is_empty() {
            out.push(RevivalCandidate {
                memory_id: row.memory_id.clone(),
                matched_predicates: matched,
                requires_revalidation_transition: true,
            });
        }
    }
    out
}

/// Read-only memory hygiene debt auditor (`EIDETIC_ENGINE_CLI.md` §9).
/// Reports every debt category without silently mutating any row or edge (`mutated_store == false`).
#[must_use]
pub fn audit_memory_hygiene(
    store: &OperationalMemoryStore,
    site_id: &str,
    as_of_ns: TimestampNs,
) -> MemoryHygieneReport {
    let anchor = store.anchor();
    let mut findings = Vec::new();
    let mut rows_inspected = 0_usize;
    let mut active_statements: BTreeMap<String, String> = BTreeMap::new();

    for row in store.rows_iter() {
        if row.scope.site_id != site_id {
            continue;
        }
        rows_inspected = rows_inspected.saturating_add(1);
        let edges = store.edges_for(&row.memory_id);

        if row.state == MemoryLifecycleState::Indeterminate {
            findings.push(MemoryHygieneFinding {
                kind: HygieneFindingKind::IndeterminatePendingReconciliation,
                memory_id: row.memory_id.clone(),
                detail: "row is Indeterminate and requires explicit reconciliation".to_owned(),
            });
        }

        if row.state.is_active_advisory() {
            // 1. Unsupported high confidence.
            let active_support_count = edges
                .iter()
                .filter(|e| {
                    e.relation == MemoryEdgeKind::SupportedBy && !e.invalidated && !e.redacted
                })
                .count();
            if row.freshness.confidence_bps >= UNSUPPORTED_HIGH_CONFIDENCE_THRESHOLD_BPS
                && active_support_count == 0
                && !row.kind.is_cautionary()
            {
                findings.push(MemoryHygieneFinding {
                    kind: HygieneFindingKind::UnsupportedHighConfidence,
                    memory_id: row.memory_id.clone(),
                    detail: format!(
                        "confidence {}bps >= {}bps with 0 active SupportedBy edges",
                        row.freshness.confidence_bps, UNSUPPORTED_HIGH_CONFIDENCE_THRESHOLD_BPS
                    ),
                });
            }

            // 2. Stale applicability epoch or KnowledgeState::Stale.
            if row.knowledge_state == KnowledgeState::Stale
                || row.scope.policy_epoch != anchor.policy_epoch
                || row.scope.privacy_epoch != anchor.privacy_epoch
            {
                findings.push(MemoryHygieneFinding {
                    kind: HygieneFindingKind::StaleApplicabilityEpoch,
                    memory_id: row.memory_id.clone(),
                    detail: format!(
                        "row epochs (policy={}, privacy={}, ks={}) trail head (policy={}, privacy={})",
                        row.scope.policy_epoch,
                        row.scope.privacy_epoch,
                        row.knowledge_state.as_str(),
                        anchor.policy_epoch,
                        anchor.privacy_epoch
                    ),
                });
            }

            // 3. Unadjudicated active contradictions.
            if edges
                .iter()
                .any(|e| e.relation == MemoryEdgeKind::ContradictedBy && !e.invalidated)
            {
                findings.push(MemoryHygieneFinding {
                    kind: HygieneFindingKind::UnadjudicatedContradiction,
                    memory_id: row.memory_id.clone(),
                    detail: "active row carries unadjudicated ContradictedBy edge".to_owned(),
                });
            }

            // 4. Duplicate normalized statement across active rows in the same site.
            let norm: String = row
                .statement
                .split_whitespace()
                .map(str::to_ascii_lowercase)
                .collect::<Vec<_>>()
                .join(" ");
            if let Some(first_id) = active_statements.get(&norm) {
                findings.push(MemoryHygieneFinding {
                    kind: HygieneFindingKind::DuplicateActiveStatement,
                    memory_id: row.memory_id.clone(),
                    detail: format!("duplicate active statement matching '{first_id}'"),
                });
            } else {
                active_statements.insert(norm, row.memory_id.clone());
            }

            // 5. Procedural rules lacking any outcome feedback.
            if row.level == MemoryLevel::Procedural
                && row.freshness.helpful_count == 0
                && row.freshness.harmful_count == 0
            {
                findings.push(MemoryHygieneFinding {
                    kind: HygieneFindingKind::ProceduralWithoutOutcomeFeedback,
                    memory_id: row.memory_id.clone(),
                    detail: "procedural rule has zero recorded helpful/harmful outcomes".to_owned(),
                });
            }

            // 6. Privacy scope broader (less restrictive) than a backing source edge permits!
            if edges.iter().any(|e| {
                !e.invalidated
                    && e.relation == MemoryEdgeKind::SupportedBy
                    && row.privacy_class < e.privacy_class
            }) {
                findings.push(MemoryHygieneFinding {
                    kind: HygieneFindingKind::PrivacyScopeExceedsSourceEdge,
                    memory_id: row.memory_id.clone(),
                    detail: format!(
                        "row privacy_class '{}' is broader than a backing source edge",
                        row.privacy_class.as_str()
                    ),
                });
            }

            // 7. Expired privacy TTL still marked active.
            if as_of_ns.0 > row.scope.privacy_ttl_until_ns.0 {
                findings.push(MemoryHygieneFinding {
                    kind: HygieneFindingKind::ExpiredPrivacyTtlStillActive,
                    memory_id: row.memory_id.clone(),
                    detail: "active row exceeded privacy_ttl_until_ns cutoff".to_owned(),
                });
            }
        }
    }

    let penalty = (findings.len() as u32).saturating_mul(1_000).min(10_000);
    let hygiene_score_bps = u16::try_from(10_000_u32.saturating_sub(penalty)).unwrap_or(0);

    MemoryHygieneReport {
        site_id: site_id.to_owned(),
        rows_inspected,
        findings,
        hygiene_score_bps,
        mutated_store: false,
    }
}

/// Immutable `propose -> review -> apply` curation engine with hash-chained audit journal and
/// `FSS-109` durable `FSSCUR01` v1 codec (`FSS-173`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CurationLedger {
    policy: CurationPolicy,
    proposals: BTreeMap<String, CurationProposal>,
    audit_log: Vec<CurationAuditEntry>,
}

impl CurationLedger {
    /// Creates an empty curation ledger governed by `policy`.
    #[must_use]
    pub fn new(policy: CurationPolicy) -> Self {
        Self {
            policy,
            proposals: BTreeMap::new(),
            audit_log: Vec::new(),
        }
    }

    /// Returns the immutable hash-chained audit log.
    #[must_use]
    pub fn audit_log(&self) -> &[CurationAuditEntry] {
        &self.audit_log
    }

    /// Looks up a curation proposal by `proposal_id`.
    #[must_use]
    pub fn proposal(&self, proposal_id: &str) -> Option<&CurationProposal> {
        self.proposals.get(proposal_id)
    }

    /// Returns the `FSS-109` durable format specification (`FSSCUR01` v1) for the audit log.
    #[must_use]
    pub fn durable_format() -> DurableFormat {
        DurableFormat::canonical(
            &CURATION_LEDGER_MAGIC,
            CURATION_LEDGER_VERSION,
            MAX_CURATION_WIRE_BYTES,
        )
    }

    /// Step 1 (`propose`): records an immutable curation proposal without mutating `store`!
    pub fn propose(
        &mut self,
        store: &OperationalMemoryStore,
        draft: CurationProposalDraft,
        authority_active: bool,
        cancelled: bool,
    ) -> Result<&CurationProposal, MemoryError> {
        if cancelled {
            return Err(MemoryError::Cancelled);
        }
        if !authority_active {
            return Err(MemoryError::AuthorityRefused(
                "curation proposal authority is revoked".to_owned(),
            ));
        }
        validate_id("proposal_id", &draft.proposal_id)?;
        validate_id("site_id", &draft.site_id)?;
        validate_id("target_memory_id", &draft.target_memory_id)?;
        validate_id("proposer_principal", &draft.proposer_principal)?;
        validate_text("rationale", &draft.rationale)?;
        validate_nonzero_sha256(
            "validation_evidence_digest",
            draft.validation_evidence_digest,
        )?;

        if self.proposals.contains_key(&draft.proposal_id) {
            return Err(MemoryError::DuplicateConflict(format!(
                "proposal_id '{}' already exists",
                draft.proposal_id
            )));
        }
        if self.proposals.len() >= MAX_CURATION_PROPOSALS {
            return Err(MemoryError::BudgetExceeded {
                bound: "MAX_CURATION_PROPOSALS",
                observed: self.proposals.len().saturating_add(1),
                maximum: MAX_CURATION_PROPOSALS,
            });
        }
        let Some(target) = store.get_row(&draft.target_memory_id) else {
            return Err(MemoryError::NotFound(format!(
                "target memory_id '{}' not found",
                draft.target_memory_id
            )));
        };
        if target.scope.site_id != draft.site_id {
            return Err(MemoryError::AuthorityRefused(format!(
                "cross-site curation proposal refused ('{}' != '{}')",
                draft.site_id, target.scope.site_id
            )));
        }

        // Validate transition-specific preconditions upfront!
        match draft.kind {
            CurationTransitionKind::PromoteCandidate => {
                if !matches!(
                    target.state,
                    MemoryLifecycleState::Staged | MemoryLifecycleState::Provisional
                ) {
                    return Err(MemoryError::InvalidInput(format!(
                        "cannot propose PromoteCandidate from state '{}'",
                        target.state.as_str()
                    )));
                }
            }
            CurationTransitionKind::Supersede => {
                let Some(ref repl_id) = draft.replacement_memory_id else {
                    return Err(MemoryError::InvalidInput(
                        "Supersede requires replacement_memory_id".to_owned(),
                    ));
                };
                validate_id("replacement_memory_id", repl_id)?;
                if repl_id == &draft.target_memory_id {
                    return Err(MemoryError::InvalidInput(
                        "cannot supersede a memory row with itself".to_owned(),
                    ));
                }
                let Some(repl) = store.get_row(repl_id) else {
                    return Err(MemoryError::NotFound(format!(
                        "replacement_memory_id '{repl_id}' not found"
                    )));
                };
                if repl.scope.site_id != draft.site_id {
                    return Err(MemoryError::AuthorityRefused(
                        "cross-site replacement_memory_id refused".to_owned(),
                    ));
                }
            }
            CurationTransitionKind::Retire => {
                if !target.state.is_active_advisory() {
                    return Err(MemoryError::InvalidInput(format!(
                        "cannot propose Retire from non-active state '{}'",
                        target.state.as_str()
                    )));
                }
            }
            CurationTransitionKind::Revive => {
                if target.state != MemoryLifecycleState::Retired {
                    return Err(MemoryError::InvalidInput(format!(
                        "Revive requires Retired state, found '{}'",
                        target.state.as_str()
                    )));
                }
                let Some(ref pred) = draft.matched_revival_predicate else {
                    return Err(MemoryError::InvalidInput(
                        "Revive requires matched_revival_predicate".to_owned(),
                    ));
                };
                validate_id("matched_revival_predicate", pred)?;
                if !target.revival_conditions.contains(pred) {
                    return Err(MemoryError::InvalidInput(format!(
                        "revival predicate '{pred}' is not declared on retired row '{}'",
                        target.memory_id
                    )));
                }
            }
            CurationTransitionKind::Quarantine => {}
            CurationTransitionKind::ReconcileIndeterminate => {
                if target.state != MemoryLifecycleState::Indeterminate {
                    return Err(MemoryError::InvalidInput(format!(
                        "ReconcileIndeterminate requires Indeterminate state, found '{}'",
                        target.state.as_str()
                    )));
                }
                if !matches!(
                    draft.reconcile_target_state,
                    Some(MemoryLifecycleState::Accepted | MemoryLifecycleState::Retired)
                ) {
                    return Err(MemoryError::InvalidInput(
                        "ReconcileIndeterminate requires reconcile_target_state of Accepted or Retired"
                            .to_owned(),
                    ));
                }
            }
        }

        let proposal = CurationProposal {
            proposal_id: draft.proposal_id.clone(),
            kind: draft.kind,
            site_id: draft.site_id,
            target_memory_id: draft.target_memory_id,
            replacement_memory_id: draft.replacement_memory_id,
            matched_revival_predicate: draft.matched_revival_predicate,
            reconcile_target_state: draft.reconcile_target_state,
            validation_evidence_digest: draft.validation_evidence_digest,
            proposer_principal: draft.proposer_principal,
            rationale: draft.rationale,
            proposed_anchor_seq: store.anchor().commit_sequence,
            proposed_at: draft.proposed_at,
            status: CurationProposalStatus::Proposed,
            reviewer_principal: None,
            review_note: None,
            reviewed_at: None,
        };
        self.proposals.insert(draft.proposal_id.clone(), proposal);
        self.proposals.get(&draft.proposal_id).ok_or_else(|| {
            MemoryError::InvalidInput("inserted curation proposal missing".to_owned())
        })
    }

    /// Step 2 (`review`): explicitly approves or rejects a `Proposed` curation transition.
    /// Enforces two-party separation (`reviewer != proposer`) for high-impact transitions.
    #[allow(clippy::too_many_arguments)]
    pub fn review_proposal(
        &mut self,
        store: &OperationalMemoryStore,
        proposal_id: &str,
        reviewer_principal: impl Into<String>,
        approve: bool,
        review_note: impl Into<String>,
        reviewed_at: TimestampNs,
        authority_active: bool,
        cancelled: bool,
    ) -> Result<&CurationProposal, MemoryError> {
        if cancelled {
            return Err(MemoryError::Cancelled);
        }
        if !authority_active {
            return Err(MemoryError::AuthorityRefused(
                "curation review authority is revoked".to_owned(),
            ));
        }
        let reviewer_principal = reviewer_principal.into();
        let review_note = review_note.into();
        validate_id("reviewer_principal", &reviewer_principal)?;
        validate_text("review_note", &review_note)?;

        let Some(prop) = self.proposals.get_mut(proposal_id) else {
            return Err(MemoryError::NotFound(format!(
                "proposal_id '{proposal_id}' not found"
            )));
        };
        if prop.status != CurationProposalStatus::Proposed {
            return Err(MemoryError::InvalidInput(format!(
                "proposal '{proposal_id}' cannot be reviewed from status '{}'",
                prop.status.as_str()
            )));
        }

        let target_level = store
            .get_row(&prop.target_memory_id)
            .map(|r| r.level)
            .ok_or_else(|| {
                MemoryError::NotFound(format!("target row '{}' missing", prop.target_memory_id))
            })?;
        let is_high_impact = prop.kind == CurationTransitionKind::Revive
            || (prop.kind == CurationTransitionKind::PromoteCandidate
                && target_level == MemoryLevel::Procedural);
        if approve
            && is_high_impact
            && self.policy.require_distinct_reviewer_for_high_impact
            && reviewer_principal == prop.proposer_principal
        {
            return Err(MemoryError::AuthorityRefused(format!(
                "self-approval refused for high-impact curation proposal '{proposal_id}'"
            )));
        }

        prop.status = if approve {
            CurationProposalStatus::ReviewedApproved
        } else {
            CurationProposalStatus::ReviewedRejected
        };
        prop.reviewer_principal = Some(reviewer_principal);
        prop.review_note = Some(review_note);
        prop.reviewed_at = Some(reviewed_at);
        Ok(prop)
    }

    /// Cancels an unapplied proposal cleanly without altering `store`.
    pub fn cancel_proposal(&mut self, proposal_id: &str) -> Result<(), MemoryError> {
        let Some(prop) = self.proposals.get_mut(proposal_id) else {
            return Err(MemoryError::NotFound(format!(
                "proposal_id '{proposal_id}' not found"
            )));
        };
        if !matches!(
            prop.status,
            CurationProposalStatus::Proposed | CurationProposalStatus::ReviewedApproved
        ) {
            return Err(MemoryError::InvalidInput(format!(
                "cannot cancel proposal '{proposal_id}' in status '{}'",
                prop.status.as_str()
            )));
        }
        prop.status = CurationProposalStatus::Cancelled;
        Ok(())
    }

    /// Marks an approved proposal `Indeterminate` (e.g., interrupted publication) so it cannot be
    /// silently re-applied without explicit reconciliation.
    pub fn mark_proposal_indeterminate(&mut self, proposal_id: &str) -> Result<(), MemoryError> {
        let Some(prop) = self.proposals.get_mut(proposal_id) else {
            return Err(MemoryError::NotFound(format!(
                "proposal_id '{proposal_id}' not found"
            )));
        };
        if prop.status != CurationProposalStatus::ReviewedApproved {
            return Err(MemoryError::InvalidInput(format!(
                "cannot mark proposal '{proposal_id}' Indeterminate from '{}'",
                prop.status.as_str()
            )));
        }
        prop.status = CurationProposalStatus::Indeterminate;
        Ok(())
    }

    /// Step 3 (`apply`): validates all gates (approval, backing evidence, trauma guard, revival
    /// signals, anchor freshness), transitions the target row in `store` without erasing history,
    /// attaches `Supersedes` / `RevivedBy` evidence edges, and appends an immutable hash-chained
    /// [`CurationAuditEntry`].
    #[allow(clippy::too_many_arguments)]
    pub fn apply_proposal(
        &mut self,
        store: &mut OperationalMemoryStore,
        trauma_guard: &TraumaGuardLedger,
        revival_signals: &ObservedRevivalSignals,
        proposal_id: &str,
        applier_principal: impl Into<String>,
        applied_at: TimestampNs,
        authority_active: bool,
        cancelled: bool,
    ) -> Result<CurationAuditEntry, MemoryError> {
        if cancelled {
            return Err(MemoryError::Cancelled);
        }
        if !authority_active {
            return Err(MemoryError::AuthorityRefused(
                "curation apply authority is revoked".to_owned(),
            ));
        }
        let applier_principal = applier_principal.into();
        validate_id("applier_principal", &applier_principal)?;
        if self.audit_log.len() >= MAX_CURATION_AUDIT_ENTRIES {
            return Err(MemoryError::BudgetExceeded {
                bound: "MAX_CURATION_AUDIT_ENTRIES",
                observed: self.audit_log.len().saturating_add(1),
                maximum: MAX_CURATION_AUDIT_ENTRIES,
            });
        }

        let prop = self
            .proposals
            .get(proposal_id)
            .ok_or_else(|| MemoryError::NotFound(format!("proposal_id '{proposal_id}' not found")))?
            .clone();

        match prop.status {
            CurationProposalStatus::ReviewedApproved => {}
            CurationProposalStatus::Indeterminate => {
                return Err(MemoryError::IndeterminateState(format!(
                    "proposal '{proposal_id}' is Indeterminate and requires reconciliation"
                )));
            }
            other => {
                return Err(MemoryError::InvalidInput(format!(
                    "proposal '{proposal_id}' cannot be applied from status '{}' (must be ReviewedApproved)",
                    other.as_str()
                )));
            }
        }
        let reviewer_principal = prop.reviewer_principal.clone().ok_or_else(|| {
            MemoryError::InvalidInput("approved proposal missing reviewer_principal".to_owned())
        })?;

        if store.anchor().commit_sequence < prop.proposed_anchor_seq {
            return Err(MemoryError::StaleAnchor(format!(
                "store anchor_seq {} precedes proposal anchor_seq {}",
                store.anchor().commit_sequence,
                prop.proposed_anchor_seq
            )));
        }

        let target_row: MemoryRow = store
            .get_row(&prop.target_memory_id)
            .ok_or_else(|| {
                MemoryError::NotFound(format!("target row '{}' not found", prop.target_memory_id))
            })?
            .clone();

        // Enforce transition-specific evidence, trauma-guard, and revival gates!
        let (target_state, new_ks, refresh_epochs) = match prop.kind {
            CurationTransitionKind::PromoteCandidate => {
                let domains = store.verify_acceptance_backing(&target_row.memory_id)?;
                let required_domains = if target_row.level == MemoryLevel::Procedural {
                    self.policy.min_procedural_support_domains
                } else {
                    self.policy.min_standard_support_domains
                };
                if domains < required_domains {
                    return Err(MemoryError::InvalidInput(format!(
                        "promotion of '{}' requires >= {required_domains} independent support domains, found {domains}",
                        target_row.memory_id
                    )));
                }
                let assess = trauma_guard.assess(&target_row, applied_at)?;
                if assess.blocks_auto_promotion {
                    return Err(MemoryError::AuthorityRefused(format!(
                        "trauma guard blocked promotion of '{}' (trauma={}bps)",
                        target_row.memory_id, assess.trauma_score_bps
                    )));
                }
                (
                    MemoryLifecycleState::Accepted,
                    Some(KnowledgeState::Known),
                    true,
                )
            }
            CurationTransitionKind::Supersede => {
                let repl_id = prop.replacement_memory_id.as_deref().ok_or_else(|| {
                    MemoryError::InvalidInput("Supersede missing replacement_memory_id".to_owned())
                })?;
                if store.get_row(repl_id).is_none() {
                    return Err(MemoryError::NotFound(format!(
                        "replacement row '{repl_id}' missing"
                    )));
                }
                (MemoryLifecycleState::Superseded, None, false)
            }
            CurationTransitionKind::Retire => {
                if !target_row.state.is_active_advisory() {
                    return Err(MemoryError::InvalidInput(format!(
                        "cannot Retire row '{}' from state '{}'",
                        target_row.memory_id,
                        target_row.state.as_str()
                    )));
                }
                (MemoryLifecycleState::Retired, None, false)
            }
            CurationTransitionKind::Revive => {
                if target_row.state != MemoryLifecycleState::Retired {
                    return Err(MemoryError::InvalidInput(format!(
                        "cannot Revive row '{}' from non-Retired state '{}'",
                        target_row.memory_id,
                        target_row.state.as_str()
                    )));
                }
                let pred = prop.matched_revival_predicate.as_deref().ok_or_else(|| {
                    MemoryError::InvalidInput("Revive missing matched_revival_predicate".to_owned())
                })?;
                if !revival_signals.active_predicates.contains(pred) {
                    return Err(MemoryError::InvalidInput(format!(
                        "revival predicate '{pred}' is not currently satisfied in ObservedRevivalSignals"
                    )));
                }
                let assess = trauma_guard.assess(&target_row, applied_at)?;
                if assess.blocks_auto_promotion {
                    return Err(MemoryError::AuthorityRefused(format!(
                        "trauma guard blocked revival of '{}' (trauma={}bps)",
                        target_row.memory_id, assess.trauma_score_bps
                    )));
                }
                (
                    MemoryLifecycleState::Revived,
                    Some(KnowledgeState::Estimated),
                    true,
                )
            }
            CurationTransitionKind::Quarantine => (
                MemoryLifecycleState::Quarantined,
                Some(KnowledgeState::Conflicted),
                false,
            ),
            CurationTransitionKind::ReconcileIndeterminate => {
                if target_row.state != MemoryLifecycleState::Indeterminate {
                    return Err(MemoryError::InvalidInput(format!(
                        "row '{}' is no longer Indeterminate",
                        target_row.memory_id
                    )));
                }
                let target_st = prop.reconcile_target_state.ok_or_else(|| {
                    MemoryError::InvalidInput(
                        "ReconcileIndeterminate missing reconcile_target_state".to_owned(),
                    )
                })?;
                (target_st, Some(KnowledgeState::Estimated), true)
            }
        };

        // Apply audited state transition cleanly while retaining immutable history!
        let (from_state, new_row_digest) = store.apply_audited_state_transition(
            &prop.target_memory_id,
            target_state,
            new_ks,
            refresh_epochs,
        )?;

        // Record explicit Supersedes or RevivedBy evidence edges!
        let anchor = store.anchor().clone();
        if prop.kind == CurationTransitionKind::Supersede
            && let Some(ref repl_id) = prop.replacement_memory_id
        {
            let edge = MemoryEvidenceEdge::seal(MemoryEvidenceEdgeDraft {
                edge_id: format!("edge:cur-sup:{}", prop.proposal_id),
                memory_id: repl_id.clone(),
                relation: MemoryEdgeKind::Supersedes,
                target_id: prop.target_memory_id.clone(),
                target_digest: new_row_digest,
                target_anchor_seq: anchor.commit_sequence,
                shared_failure_domain: Some("domain:curation-supersession".to_owned()),
                site_id: prop.site_id.clone(),
                required_capability: target_row.required_capability.clone(),
                privacy_class: target_row.privacy_class,
                redacted: false,
                invalidated: false,
                recorded_at: applied_at,
            })?;
            store.insert_edge(edge, false)?;
        } else if prop.kind == CurationTransitionKind::Revive
            && let Some(ref pred) = prop.matched_revival_predicate
        {
            let edge = MemoryEvidenceEdge::seal(MemoryEvidenceEdgeDraft {
                edge_id: format!("edge:cur-rev:{}", prop.proposal_id),
                memory_id: prop.target_memory_id.clone(),
                relation: MemoryEdgeKind::RevivedBy,
                target_id: pred.clone(),
                target_digest: prop.validation_evidence_digest,
                target_anchor_seq: anchor.commit_sequence,
                shared_failure_domain: Some("domain:curation-revival".to_owned()),
                site_id: prop.site_id.clone(),
                required_capability: target_row.required_capability.clone(),
                privacy_class: target_row.privacy_class,
                redacted: false,
                invalidated: false,
                recorded_at: applied_at,
            })?;
            store.insert_edge(edge, false)?;
        }

        let sequence = (self.audit_log.len() as u64).saturating_add(1);
        let prev_entry_digest = self
            .audit_log
            .last()
            .map_or_else(zero_digest, |e| e.entry_digest);
        let mut entry = CurationAuditEntry {
            sequence,
            prev_entry_digest,
            proposal_id: prop.proposal_id.clone(),
            kind: prop.kind,
            site_id: prop.site_id,
            target_memory_id: prop.target_memory_id,
            replacement_memory_id: prop.replacement_memory_id,
            matched_revival_predicate: prop.matched_revival_predicate,
            from_state,
            to_state: target_state,
            new_row_digest,
            validation_evidence_digest: prop.validation_evidence_digest,
            proposer_principal: prop.proposer_principal,
            reviewer_principal,
            applier_principal,
            anchor_seq: anchor.commit_sequence,
            anchor_state_root: anchor.state_root,
            applied_at,
            grants_effect_authority: false,
            mutates_policy_or_truth: false,
            entry_digest: ContentDigest::sha256(b"unsealed-curation-entry"),
        };
        entry.entry_digest = entry.compute_digest()?;
        self.audit_log.push(entry.clone());

        if let Some(p) = self.proposals.get_mut(proposal_id) {
            p.status = CurationProposalStatus::Applied;
        }
        Ok(entry)
    }

    /// Serializes the immutable hash-chained curation audit log inside an `FSS-109` `FSSCUR01` v1
    /// checksummed envelope.
    pub fn audit_log_to_wire_bytes(&self) -> Result<Vec<u8>, MemoryError> {
        let mut enc = CanonicalEncoder::new();
        enc.u32(CURATION_LEDGER_VERSION);
        enc.u64(self.audit_log.len() as u64);
        for entry in &self.audit_log {
            entry.encode_body(&mut enc);
            enc.digest(entry.entry_digest);
        }
        let payload = enc
            .finish_checked()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        Ok(Self::durable_format().encode(&payload)?)
    }

    /// Decodes and verifies a checksummed `FSSCUR01` v1 curation audit log, checking EVERY entry's
    /// SHA-256 digest AND strict hash-chain linkage (`sequence`, `prev_entry_digest`) fail-closed!
    pub fn audit_log_from_wire_bytes(raw: &[u8]) -> Result<Vec<CurationAuditEntry>, MemoryError> {
        let frame = Self::durable_format().decode(raw)?;
        let map_e = |e: fss_core::ContractError| MemoryError::MalformedWire(e.to_string());
        let mut dec = CanonicalDecoder::new(frame.payload());

        let version = dec.u32().map_err(map_e)?;
        if version != CURATION_LEDGER_VERSION {
            return Err(MemoryError::Durable(DurableError::UnknownVersion {
                expected_min: CURATION_LEDGER_VERSION,
                expected_max: CURATION_LEDGER_VERSION,
                actual: version,
            }));
        }
        let len = usize::try_from(dec.u64().map_err(map_e)?)
            .map_err(|_| MemoryError::MalformedWire("audit_log len overflow".to_owned()))?;
        if len > MAX_CURATION_AUDIT_ENTRIES {
            return Err(MemoryError::BudgetExceeded {
                bound: "MAX_CURATION_AUDIT_ENTRIES",
                observed: len,
                maximum: MAX_CURATION_AUDIT_ENTRIES,
            });
        }
        let mut entries = Vec::with_capacity(len);
        let mut expected_prev = zero_digest();
        for idx in 0..len {
            let entry = CurationAuditEntry::decode_body(&mut dec)?;
            let expected_seq = (idx as u64).saturating_add(1);
            if entry.sequence != expected_seq || entry.prev_entry_digest != expected_prev {
                return Err(MemoryError::MalformedWire(format!(
                    "broken curation audit hash chain at seq {} (expected seq {expected_seq})",
                    entry.sequence
                )));
            }
            expected_prev = entry.entry_digest;
            entries.push(entry);
        }
        dec.ensure_finished().map_err(map_e)?;
        Ok(entries)
    }
}
