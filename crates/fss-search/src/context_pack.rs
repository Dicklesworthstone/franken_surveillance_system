#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Deterministic operational memory context packs with decomposed score ledger, byte-stable
//! `pack_hash`, type quotas, redundancy control, and native `fss_core::SemanticCompressionReceipt`
//! (`FSS-174`, `fss-x4a.23.24`, `WP-170`, `docs/deep-dives/EIDETIC_ENGINE_CLI.md` §6 & §12).
//!
//! Composes [`crate::memory`] (`FSS-171`), [`crate::memory_guard`] (`FSS-172`),
//! [`fss_core::SemanticCompressionReceipt`], and `FSS-109` ([`DurableFormat`]) with pure integer
//! arithmetic (zero floating-point drift across platforms) and strict security/epistemic invariants:
//!
//! - **Capability- and privacy-PRE-FILTERED selection (`INV-068`, `INV-069`):** unauthorized,
//!   cross-site, privacy-exceeding, redacted, or TTL-expired rows/edges are stripped BEFORE
//!   scoring, redundancy checks, quota allocation, budget accounting, or compression receipt
//!   generation—yielding BIT-IDENTICAL `pack_hash`, `score_ledger`, and `compression_receipt`!
//! - **Critical safety preservation (`AGENTS.md`):** cautionary rows (`AntiPattern`,
//!   `Counterexample`, `FailureMode`, `ModelLimitation`) and rows with active contradictions or
//!   invalidations are ranked FIRST, NEVER dropped by redundancy pruning, and if a tight budget
//!   cannot hold all critical/cautionary items, packing fails closed with
//!   [`MemoryError::BudgetExceeded`] instead of silently omitting a safety warning.
//! - **Decomposed integer score ledger:** every evaluated authorized candidate records exact
//!   `(relevance_bps, freshness_bps, importance_bps, cautionary_bonus_bps, trauma_penalty_bps,
//!   composite_score_bps)`, its exact `SelectionDecision`, and `what_would_change` counterfactual
//!   explanation.
//! - **Hard token/byte/item/work limits + priced expansion handles:** omitted optional items
//!   receive priced [`ExpansionHandle`] entries validated through
//!   [`SemanticCompressionReceipt::validate`].
//! - **Durable `FSS-109` binary codec (`FSSPCK01` v1):** roundtrips canonical context packs
//!   fail-closed on magic/version/tamper/truncation/trailing bytes or forged authority.

use std::collections::{BTreeMap, BTreeSet};

use fss_core::durable::{DurableError, DurableFormat};
use fss_core::{
    BudgetVector, CanonicalDecoder, CanonicalEncoder, Completeness, CompressionCompleteness,
    CompressionStopReason, ContentDigest, CriticalPreservation, ExpansionHandle, LedgerAnchor,
    SemanticCompressionReceipt,
};

use crate::memory::{
    MAX_MEMORY_ID_BYTES, MAX_MEMORY_QUERY_WORK, MemoryAccessScope, MemoryEdgeKind, MemoryError,
    MemoryKind, MemoryLevel, MemoryRow, OperationalMemoryStore,
};
use crate::memory_guard::{BPS_SCALE, TraumaGuardLedger};

/// Durable binary magic for serialized [`DeterministicContextPack`] envelopes (`FSS-109`).
pub const CONTEXT_PACK_MAGIC: [u8; 8] = *b"FSSPCK01";
/// Supported durable format version for [`DeterministicContextPack`].
pub const CONTEXT_PACK_VERSION: u32 = 1;
/// Internal canonical digest domain for [`DeterministicContextPack::pack_hash`].
pub const CONTEXT_PACK_DIGEST_DOMAIN: &str = "operational_memory_context_pack.v1";
/// Canonical CGSE tie-break identifier recorded in every pack.
pub const CONTEXT_PACK_TIE_BREAK_RULE: &str =
    "cgse:context_pack:critical_desc:composite_desc:freshness_desc:memory_id_asc:v1";
/// Hard ceiling on serialized context pack wire bytes (2 MiB).
pub const MAX_CONTEXT_PACK_WIRE_BYTES: usize = 2 * 1024 * 1024;
/// Hard ceiling on items admitted into one context pack.
pub const MAX_CONTEXT_PACK_ITEMS: usize = 128;

/// Hard token, byte, item, and work budgets enforced strictly during context-pack assembly.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ContextPackBudgets {
    /// Hard output token ceiling (deterministic `ceil(bytes / 4) + 8` per item).
    pub max_tokens: u64,
    /// Hard output byte ceiling.
    pub max_bytes: u64,
    /// Hard selected item ceiling (`1..=MAX_CONTEXT_PACK_ITEMS`).
    pub max_items: usize,
    /// Hard work-unit ceiling (`1..=MAX_MEMORY_QUERY_WORK`).
    pub max_work_units: u32,
}

impl Default for ContextPackBudgets {
    fn default() -> Self {
        Self {
            max_tokens: 1_024,
            max_bytes: 4_096,
            max_items: 16,
            max_work_units: 2_048,
        }
    }
}

/// Deterministic per-category item quotas and redundancy control threshold (`EIDETIC_ENGINE_CLI.md` §6).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ContextPackQuotas {
    /// Maximum cautionary/warning items (`AntiPattern`, `Counterexample`, `FailureMode`, `ModelLimitation`).
    pub max_cautionary_items: usize,
    /// Maximum non-cautionary `Procedural` items.
    pub max_procedural_items: usize,
    /// Maximum non-cautionary `Episodic` items.
    pub max_episodic_items: usize,
    /// Maximum non-cautionary `Semantic` items.
    pub max_semantic_items: usize,
    /// Maximum non-cautionary `Working` items.
    pub max_working_items: usize,
    /// Integer token-set Jaccard overlap threshold in bps (`0..=10_000`) above which non-cautionary
    /// near-duplicate items are omitted as redundant (cautionary items are NEVER pruned!).
    pub max_redundancy_jaccard_bps: u16,
}

impl Default for ContextPackQuotas {
    fn default() -> Self {
        Self {
            max_cautionary_items: 8,
            max_procedural_items: 4,
            max_episodic_items: 4,
            max_semantic_items: 4,
            max_working_items: 4,
            max_redundancy_jaccard_bps: 7_500,
        }
    }
}

/// Request parameters for deterministic operational memory context-pack construction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContextPackRequest {
    /// Stable schema-token pack identifier (e.g. `"pack-west-gate-001"`).
    pub pack_id: String,
    /// Registered agent view identifier for `SemanticCompressionReceipt` (e.g. `"AVIEW-002"`).
    pub view_id: String,
    /// Task focus prompt/description used strictly for lexical relevance matching (never authority!).
    pub task_focus: String,
    /// Optional zone coordinate filter/boost.
    pub zone_id: Option<String>,
    /// Optional device generation coordinate boost.
    pub device_generation: Option<String>,
    /// Optional model generation coordinate boost.
    pub model_generation: Option<String>,
    /// Optional firmware generation coordinate boost.
    pub firmware_generation: Option<String>,
    /// Hard output/work budgets.
    pub budgets: ContextPackBudgets,
    /// Type quotas and redundancy ceiling.
    pub quotas: ContextPackQuotas,
}

/// Exact disposition recorded for every authorized candidate in the score ledger.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SelectionDecision {
    /// Included in the context pack at 1-based `rank`.
    Selected {
        /// 1-based deterministic rank inside the pack.
        rank: usize,
    },
    /// Omitted because remaining token, byte, or item budget could not fit the item cleanly.
    OmittedBudget {
        /// Priced hydration handle emitted in `SemanticCompressionReceipt::expansion_handles`.
        handle_id: String,
    },
    /// Omitted because its memory-level category quota was already satisfied.
    OmittedQuota {
        /// Priced hydration handle emitted in `SemanticCompressionReceipt::expansion_handles`.
        handle_id: String,
    },
    /// Omitted because its statement token overlap exceeded `max_redundancy_jaccard_bps`.
    OmittedRedundant {
        /// Higher-ranked item that already covered this statement.
        duplicate_of: String,
        /// Exact integer Jaccard overlap in basis points.
        jaccard_bps: u16,
        /// Priced hydration handle emitted in `SemanticCompressionReceipt::expansion_handles`.
        handle_id: String,
    },
}

impl SelectionDecision {
    fn encode_body(&self, enc: &mut CanonicalEncoder) {
        match self {
            Self::Selected { rank } => {
                enc.u8(1);
                enc.u64(*rank as u64);
            }
            Self::OmittedBudget { handle_id } => {
                enc.u8(2);
                enc.text(handle_id);
            }
            Self::OmittedQuota { handle_id } => {
                enc.u8(3);
                enc.text(handle_id);
            }
            Self::OmittedRedundant {
                duplicate_of,
                jaccard_bps,
                handle_id,
            } => {
                enc.u8(4);
                enc.text(duplicate_of);
                enc.u32(u32::from(*jaccard_bps));
                enc.text(handle_id);
            }
        }
    }

    fn decode_body(dec: &mut CanonicalDecoder<'_>) -> Result<Self, MemoryError> {
        let map_e = |e: fss_core::ContractError| MemoryError::MalformedWire(e.to_string());
        match dec.u8().map_err(map_e)? {
            1 => {
                let rank = usize::try_from(dec.u64().map_err(map_e)?)
                    .map_err(|_| MemoryError::MalformedWire("rank overflow".to_owned()))?;
                Ok(Self::Selected { rank })
            }
            2 => Ok(Self::OmittedBudget {
                handle_id: dec.text().map_err(map_e)?.to_owned(),
            }),
            3 => Ok(Self::OmittedQuota {
                handle_id: dec.text().map_err(map_e)?.to_owned(),
            }),
            4 => {
                let duplicate_of = dec.text().map_err(map_e)?.to_owned();
                let jaccard_bps = u16::try_from(dec.u32().map_err(map_e)?)
                    .map_err(|_| MemoryError::MalformedWire("jaccard_bps overflow".to_owned()))?;
                let handle_id = dec.text().map_err(map_e)?.to_owned();
                Ok(Self::OmittedRedundant {
                    duplicate_of,
                    jaccard_bps,
                    handle_id,
                })
            }
            other => Err(MemoryError::MalformedWire(format!(
                "unknown SelectionDecision tag {other}"
            ))),
        }
    }
}

/// Transparent decomposed integer score breakdown for one authorized candidate (`FSS-174`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContextScoreLedgerEntry {
    /// Stable memory identifier.
    pub memory_id: String,
    /// Canonical row digest.
    pub row_digest: ContentDigest,
    /// Memory level (`Working`, `Episodic`, `Semantic`, `Procedural`).
    pub level: MemoryLevel,
    /// Memory kind (`AntiPattern`, `Counterexample`, `Runbook`, etc.).
    pub kind: MemoryKind,
    /// True iff this item is safety-critical (`is_cautionary || has_active_contradiction || stale_or_invalidated`).
    pub is_critical_class: bool,
    /// True iff an authorized active `ContradictedBy` edge attaches to this row.
    pub has_active_contradiction: bool,
    /// True iff epoch drift or invalidated source edges mark this row stale.
    pub stale_or_invalidated: bool,
    /// Lexical + scope-coordinate relevance component (`0..=10_000 bps`).
    pub relevance_bps: u16,
    /// Decayed confidence freshness component from `FSS-172` (`0..=10_000 bps`).
    pub freshness_bps: u16,
    /// Recorded importance component (`0..=10_000 bps`).
    pub importance_bps: u16,
    /// Explicit safety/cautionary boost (`0` or `5_000 bps`).
    pub cautionary_bonus_bps: u16,
    /// Asymmetric trauma penalty for non-inverted rows with harmful history (`0..=10_000 bps`).
    pub trauma_penalty_bps: u16,
    /// Exact integer composite score combining all 5 components deterministically.
    pub composite_score_bps: u32,
    /// Deterministic estimated token cost.
    pub estimated_tokens: u64,
    /// Deterministic estimated canonical byte cost.
    pub estimated_bytes: u64,
    /// Exact selection/omission disposition.
    pub decision: SelectionDecision,
    /// Explicit counterfactual explanation of why this item was selected or omitted.
    pub what_would_change: String,
}

impl ContextScoreLedgerEntry {
    fn encode_body(&self, enc: &mut CanonicalEncoder) {
        enc.text(&self.memory_id);
        enc.digest(self.row_digest);
        enc.u8(self.level as u8);
        enc.u8(self.kind as u8);
        enc.bool(self.is_critical_class);
        enc.bool(self.has_active_contradiction);
        enc.bool(self.stale_or_invalidated);
        enc.u32(u32::from(self.relevance_bps));
        enc.u32(u32::from(self.freshness_bps));
        enc.u32(u32::from(self.importance_bps));
        enc.u32(u32::from(self.cautionary_bonus_bps));
        enc.u32(u32::from(self.trauma_penalty_bps));
        enc.u32(self.composite_score_bps);
        enc.u64(self.estimated_tokens);
        enc.u64(self.estimated_bytes);
        self.decision.encode_body(enc);
        enc.text(&self.what_would_change);
    }

    fn decode_body(dec: &mut CanonicalDecoder<'_>) -> Result<Self, MemoryError> {
        let map_e = |e: fss_core::ContractError| MemoryError::MalformedWire(e.to_string());
        let memory_id = dec.text().map_err(map_e)?.to_owned();
        let row_digest = dec.digest().map_err(map_e)?;
        let level = decode_level_tag(dec.u8().map_err(map_e)?)?;
        let kind = decode_kind_tag(dec.u8().map_err(map_e)?)?;
        let is_critical_class = dec.bool().map_err(map_e)?;
        let has_active_contradiction = dec.bool().map_err(map_e)?;
        let stale_or_invalidated = dec.bool().map_err(map_e)?;
        let relevance_bps = u16::try_from(dec.u32().map_err(map_e)?)
            .map_err(|_| MemoryError::MalformedWire("relevance_bps overflow".to_owned()))?;
        let freshness_bps = u16::try_from(dec.u32().map_err(map_e)?)
            .map_err(|_| MemoryError::MalformedWire("freshness_bps overflow".to_owned()))?;
        let importance_bps = u16::try_from(dec.u32().map_err(map_e)?)
            .map_err(|_| MemoryError::MalformedWire("importance_bps overflow".to_owned()))?;
        let cautionary_bonus_bps = u16::try_from(dec.u32().map_err(map_e)?)
            .map_err(|_| MemoryError::MalformedWire("cautionary_bonus_bps overflow".to_owned()))?;
        let trauma_penalty_bps = u16::try_from(dec.u32().map_err(map_e)?)
            .map_err(|_| MemoryError::MalformedWire("trauma_penalty_bps overflow".to_owned()))?;
        let composite_score_bps = dec.u32().map_err(map_e)?;
        let estimated_tokens = dec.u64().map_err(map_e)?;
        let estimated_bytes = dec.u64().map_err(map_e)?;
        let decision = SelectionDecision::decode_body(dec)?;
        let what_would_change = dec.text().map_err(map_e)?.to_owned();
        Ok(Self {
            memory_id,
            row_digest,
            level,
            kind,
            is_critical_class,
            has_active_contradiction,
            stale_or_invalidated,
            relevance_bps,
            freshness_bps,
            importance_bps,
            cautionary_bonus_bps,
            trauma_penalty_bps,
            composite_score_bps,
            estimated_tokens,
            estimated_bytes,
            decision,
            what_would_change,
        })
    }
}

/// Complete, byte-stable deterministic operational memory context pack with decomposed score
/// ledger, `pack_hash`, and validated [`SemanticCompressionReceipt`] (`FSS-174`).
#[derive(Clone, Debug, PartialEq)]
pub struct DeterministicContextPack {
    /// Format version (`CONTEXT_PACK_VERSION`).
    pub format_version: u32,
    /// Stable pack identifier.
    pub pack_id: String,
    /// Registered agent view identifier.
    pub view_id: String,
    /// Authoritative [`LedgerAnchor`] pinned by this pack.
    pub anchor: LedgerAnchor,
    /// Canonical CGSE tie-break rule identifier.
    pub tie_break_rule: String,
    /// Selected advisory operational memory rows in deterministic rank order.
    pub selected_rows: Vec<MemoryRow>,
    /// Full decomposed score ledger covering EVERY evaluated authorized candidate (selected + omitted).
    pub score_ledger: Vec<ContextScoreLedgerEntry>,
    /// Native validated [`SemanticCompressionReceipt`] with lossless `CriticalPreservation` and
    /// priced [`ExpansionHandle`] entries for all omitted optional items!
    pub compression_receipt: SemanticCompressionReceipt,
    /// Exact deterministic token count consumed (`<= budgets.max_tokens`).
    pub actual_tokens: u64,
    /// Exact deterministic byte count consumed (`<= budgets.max_bytes`).
    pub actual_bytes: u64,
    /// Authorized work units consumed (`<= budgets.max_work_units`).
    pub work_units_used: u32,
    /// Always `false`: operational memory packs never certify physical absence.
    pub certifies_physical_absence: bool,
    /// Always `false`: operational memory packs never grant capabilities or effect authority.
    pub grants_effect_authority: bool,
    /// Always `false`: operational memory packs never rewrite policy or canonical truth.
    pub mutates_policy_or_truth: bool,
    /// Canonical domain-separated SHA-256 pack hash over anchor, selected rows, and score ledger.
    pub pack_hash: ContentDigest,
}

fn validate_token_id(field: &'static str, raw: &str) -> Result<(), MemoryError> {
    if raw.is_empty()
        || raw.len() > MAX_MEMORY_ID_BYTES
        || !raw.bytes().enumerate().all(|(i, b)| {
            if i == 0 {
                b.is_ascii_alphanumeric()
            } else {
                b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'_' | b'+' | b'/' | b'-')
            }
        })
    {
        return Err(MemoryError::InvalidInput(format!(
            "{field} '{raw}' must be a valid schema token identifier"
        )));
    }
    Ok(())
}

fn tokenize_normalized(text: &str) -> BTreeSet<String> {
    let mut tokens = BTreeSet::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            cur.push(ch.to_ascii_lowercase());
        } else if !cur.is_empty() {
            if cur.len() >= 2 {
                tokens.insert(std::mem::take(&mut cur));
            } else {
                cur.clear();
            }
        }
    }
    if cur.len() >= 2 {
        tokens.insert(cur);
    }
    tokens
}

fn jaccard_bps(a: &BTreeSet<String>, b: &BTreeSet<String>) -> u16 {
    if a.is_empty() || b.is_empty() {
        return 0;
    }
    let inter = a.intersection(b).count() as u64;
    let union = a.union(b).count() as u64;
    if union == 0 {
        return 0;
    }
    let bps = (inter.saturating_mul(u64::from(BPS_SCALE))) / union;
    u16::try_from(bps.min(u64::from(BPS_SCALE))).unwrap_or(BPS_SCALE as u16)
}

fn estimate_row_cost(row: &MemoryRow) -> (u64, u64) {
    // Deterministic canonical cost: statement + id + fixed metadata overhead (zero float drift).
    let bytes = (row.memory_id.len() + row.statement.len() + 64) as u64;
    let tokens = bytes.div_ceil(4).saturating_add(4);
    (tokens, bytes)
}

fn semantic_class_label(row: &MemoryRow, is_critical: bool) -> &'static str {
    if is_critical {
        "memory:critical_cautionary"
    } else {
        match row.level {
            MemoryLevel::Working => "memory:working",
            MemoryLevel::Episodic => "memory:episodic",
            MemoryLevel::Semantic => "memory:semantic",
            MemoryLevel::Procedural => "memory:procedural",
        }
    }
}

fn encode_anchor(enc: &mut CanonicalEncoder, a: &LedgerAnchor) {
    enc.text(&a.site_lineage);
    enc.u64(a.ledger_epoch);
    enc.u64(a.commit_sequence);
    enc.u64(a.adapter_registry_epoch);
    enc.u64(a.schema_epoch);
    enc.u64(a.policy_epoch);
    enc.u64(a.privacy_epoch);
    enc.digest(a.state_root);
}

fn decode_anchor(dec: &mut CanonicalDecoder<'_>) -> Result<LedgerAnchor, MemoryError> {
    let map_e = |e: fss_core::ContractError| MemoryError::MalformedWire(e.to_string());
    Ok(LedgerAnchor {
        site_lineage: dec.text().map_err(map_e)?.to_owned(),
        ledger_epoch: dec.u64().map_err(map_e)?,
        commit_sequence: dec.u64().map_err(map_e)?,
        adapter_registry_epoch: dec.u64().map_err(map_e)?,
        schema_epoch: dec.u64().map_err(map_e)?,
        policy_epoch: dec.u64().map_err(map_e)?,
        privacy_epoch: dec.u64().map_err(map_e)?,
        state_root: dec.digest().map_err(map_e)?,
    })
}

fn decode_level_tag(tag: u8) -> Result<MemoryLevel, MemoryError> {
    match tag {
        1 => Ok(MemoryLevel::Working),
        2 => Ok(MemoryLevel::Episodic),
        3 => Ok(MemoryLevel::Semantic),
        4 => Ok(MemoryLevel::Procedural),
        other => Err(MemoryError::MalformedWire(format!(
            "unknown MemoryLevel tag {other}"
        ))),
    }
}

fn decode_kind_tag(tag: u8) -> Result<MemoryKind, MemoryError> {
    match tag {
        1 => Ok(MemoryKind::EvidenceLinkedLesson),
        2 => Ok(MemoryKind::BenignRoutine),
        3 => Ok(MemoryKind::FailureMode),
        4 => Ok(MemoryKind::AntiPattern),
        5 => Ok(MemoryKind::OperatorFeedback),
        6 => Ok(MemoryKind::Runbook),
        7 => Ok(MemoryKind::Counterexample),
        8 => Ok(MemoryKind::DeviceQuirk),
        9 => Ok(MemoryKind::CalibrationNote),
        10 => Ok(MemoryKind::ModelLimitation),
        other => Err(MemoryError::MalformedWire(format!(
            "unknown MemoryKind tag {other}"
        ))),
    }
}

/// Builds a deterministic, capability-pre-filtered [`DeterministicContextPack`] with full
/// decomposed integer score ledger, byte-stable `pack_hash`, and validated
/// [`SemanticCompressionReceipt`].
pub fn build_deterministic_context_pack(
    store: &OperationalMemoryStore,
    trauma_guard: &TraumaGuardLedger,
    scope: &MemoryAccessScope,
    request: &ContextPackRequest,
) -> Result<DeterministicContextPack, MemoryError> {
    if scope.cancelled {
        return Err(MemoryError::Cancelled);
    }
    if !scope.authority_active {
        return Err(MemoryError::AuthorityRefused(
            "context pack authority is revoked".to_owned(),
        ));
    }
    let anchor = store.anchor();
    if scope.expected_policy_epoch != anchor.policy_epoch
        || scope.expected_privacy_epoch != anchor.privacy_epoch
    {
        return Err(MemoryError::StaleAnchor(format!(
            "caller epochs (policy={}, privacy={}) diverge from store anchor (policy={}, privacy={})",
            scope.expected_policy_epoch,
            scope.expected_privacy_epoch,
            anchor.policy_epoch,
            anchor.privacy_epoch
        )));
    }
    validate_token_id("pack_id", &request.pack_id)?;
    validate_token_id("view_id", &request.view_id)?;
    if request.budgets.max_items == 0 || request.budgets.max_items > MAX_CONTEXT_PACK_ITEMS {
        return Err(MemoryError::BudgetExceeded {
            bound: "budgets.max_items",
            observed: request.budgets.max_items,
            maximum: MAX_CONTEXT_PACK_ITEMS,
        });
    }
    if request.budgets.max_work_units == 0 || request.budgets.max_work_units > MAX_MEMORY_QUERY_WORK
    {
        return Err(MemoryError::BudgetExceeded {
            bound: "budgets.max_work_units",
            observed: request.budgets.max_work_units as usize,
            maximum: MAX_MEMORY_QUERY_WORK as usize,
        });
    }
    if request.budgets.max_tokens == 0 || request.budgets.max_bytes == 0 {
        return Err(MemoryError::InvalidInput(
            "budgets.max_tokens and budgets.max_bytes must be >= 1".to_owned(),
        ));
    }

    let query_tokens = tokenize_normalized(&request.task_focus);

    // 1. MANDATORY PRE-FILTER BEFORE ANY WORK ACCOUNTING, SCORING, OR QUOTA CHECK!
    let authorized_rows: Vec<&MemoryRow> = store
        .rows_iter()
        .filter(|row| {
            !row.redacted
                && row.state.is_active_advisory()
                && row.scope.site_id == scope.site_id
                && row.privacy_class <= scope.max_privacy_class
                && scope
                    .granted_capabilities
                    .contains(&row.required_capability)
                && scope.as_of_ns.0 >= row.scope.valid_from_ns.0
                && row
                    .scope
                    .valid_until_ns
                    .is_none_or(|u| scope.as_of_ns.0 <= u.0)
                && scope.as_of_ns.0 <= row.scope.privacy_ttl_until_ns.0
        })
        .collect();

    struct ScoredCandidate<'a> {
        row: &'a MemoryRow,
        tokens: BTreeSet<String>,
        is_critical: bool,
        has_active_contradiction: bool,
        stale_or_invalidated: bool,
        relevance_bps: u16,
        freshness_bps: u16,
        importance_bps: u16,
        cautionary_bonus_bps: u16,
        trauma_penalty_bps: u16,
        composite_score_bps: u32,
        est_tokens: u64,
        est_bytes: u64,
    }

    let mut work_used = 0_u32;
    let mut scored: Vec<ScoredCandidate<'_>> = Vec::with_capacity(authorized_rows.len());

    for row in authorized_rows {
        work_used = work_used.saturating_add(1);
        if work_used > request.budgets.max_work_units {
            return Err(MemoryError::BudgetExceeded {
                bound: "budgets.max_work_units",
                observed: work_used as usize,
                maximum: request.budgets.max_work_units as usize,
            });
        }

        // Inspect ONLY authorized non-redacted edges for this row!
        let mut has_active_contradiction = false;
        let mut has_invalidated_edge = false;
        for edge in store.edges_for(&row.memory_id).into_iter().filter(|e| {
            !e.redacted
                && e.site_id == scope.site_id
                && e.privacy_class <= scope.max_privacy_class
                && scope.granted_capabilities.contains(&e.required_capability)
        }) {
            work_used = work_used.saturating_add(1);
            if work_used > request.budgets.max_work_units {
                return Err(MemoryError::BudgetExceeded {
                    bound: "budgets.max_work_units",
                    observed: work_used as usize,
                    maximum: request.budgets.max_work_units as usize,
                });
            }
            if edge.invalidated {
                has_invalidated_edge = true;
            }
            if edge.relation == MemoryEdgeKind::ContradictedBy && !edge.invalidated {
                has_active_contradiction = true;
            }
        }

        let stale_or_invalidated = row.knowledge_state == fss_core::KnowledgeState::Stale
            || row.scope.policy_epoch != anchor.policy_epoch
            || row.scope.privacy_epoch != anchor.privacy_epoch
            || has_invalidated_edge;

        // Scope coordinate match + lexical relevance (pure integer bps!).
        let stmt_tokens = tokenize_normalized(&row.statement);
        let lexical_bps = if query_tokens.is_empty() {
            2_500_u32
        } else {
            let matched = query_tokens.intersection(&stmt_tokens).count() as u64;
            let denom = query_tokens.len() as u64;
            ((matched.saturating_mul(6_000)) / denom.max(1)) as u32
        };
        let mut coord_bonus = 0_u32;
        if let Some(ref z) = request.zone_id
            && row.scope.zone_ids.contains(z)
        {
            coord_bonus += 2_000;
        }
        if let Some(ref d) = request.device_generation
            && row.scope.device_generations.contains(d)
        {
            coord_bonus += 1_000;
        }
        if let Some(ref m) = request.model_generation
            && row.scope.model_generations.contains(m)
        {
            coord_bonus += 1_000;
        }
        if let Some(ref f) = request.firmware_generation
            && row.scope.firmware_generations.contains(f)
        {
            coord_bonus += 1_000;
        }
        let relevance_bps =
            u16::try_from((lexical_bps + coord_bonus).min(BPS_SCALE)).unwrap_or(BPS_SCALE as u16);

        let assess = trauma_guard.assess(row, scope.as_of_ns)?;
        let freshness_bps = assess.decay.effective_confidence_bps;
        let importance_bps = row.freshness.importance_bps;
        let is_critical =
            row.kind.is_cautionary() || has_active_contradiction || stale_or_invalidated;
        let cautionary_bonus_bps = if is_critical { 5_000_u16 } else { 0_u16 };
        // Non-inverted rows carrying harmful trauma get penalized; inverted AntiPatterns are warnings!
        let trauma_penalty_bps = if row.freshness.trauma_inverted {
            0
        } else {
            assess.trauma_score_bps
        };

        // Decomposed integer composite score:
        // 40% relevance + 30% freshness + 30% importance + cautionary_bonus - trauma_penalty
        let weighted = (u32::from(relevance_bps) * 40
            + u32::from(freshness_bps) * 30
            + u32::from(importance_bps) * 30)
            / 100;
        let composite_score_bps = weighted
            .saturating_add(u32::from(cautionary_bonus_bps))
            .saturating_sub(u32::from(trauma_penalty_bps));

        let (est_tokens, est_bytes) = estimate_row_cost(row);
        scored.push(ScoredCandidate {
            row,
            tokens: stmt_tokens,
            is_critical,
            has_active_contradiction,
            stale_or_invalidated,
            relevance_bps,
            freshness_bps,
            importance_bps,
            cautionary_bonus_bps,
            trauma_penalty_bps,
            composite_score_bps,
            est_tokens,
            est_bytes,
        });
    }

    // 2. Deterministic CGSE tie-break ordering (input-order invariant!):
    //    critical DESC -> composite DESC -> freshness DESC -> memory_id ASC
    scored.sort_by(|a, b| {
        b.is_critical
            .cmp(&a.is_critical)
            .then_with(|| b.composite_score_bps.cmp(&a.composite_score_bps))
            .then_with(|| b.freshness_bps.cmp(&a.freshness_bps))
            .then_with(|| a.row.memory_id.cmp(&b.row.memory_id))
    });

    // 3. Deterministic quota, redundancy, and hard-budget packing!
    let mut selected_rows: Vec<MemoryRow> = Vec::new();
    let mut selected_token_sets: Vec<(String, BTreeSet<String>)> = Vec::new();
    let mut score_ledger: Vec<ContextScoreLedgerEntry> = Vec::with_capacity(scored.len());
    let mut expansion_handles: Vec<ExpansionHandle> = Vec::new();
    let mut selected_classes: BTreeSet<String> = BTreeSet::new();
    let mut omitted_classes: BTreeSet<String> = BTreeSet::new();
    let mut class_omitted_counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut class_seen: BTreeSet<String> = BTreeSet::new();

    let mut actual_tokens = 0_u64;
    let mut actual_bytes = 0_u64;
    let mut known_critical_items = 0_u64;
    let mut quota_used_cautionary = 0_usize;
    let mut quota_used_proc = 0_usize;
    let mut quota_used_epis = 0_usize;
    let mut quota_used_sem = 0_usize;
    let mut quota_used_work = 0_usize;
    let mut hit_budget = false;

    for cand in scored {
        let class_label = semantic_class_label(cand.row, cand.is_critical).to_owned();
        class_seen.insert(class_label.clone());
        if cand.is_critical {
            known_critical_items = known_critical_items.saturating_add(1);
        }

        // Check redundancy (NEVER prune critical/cautionary/contradiction items!).
        let mut redundant_of: Option<(String, u16)> = None;
        if !cand.is_critical {
            for (prev_id, prev_toks) in &selected_token_sets {
                let jac = jaccard_bps(&cand.tokens, prev_toks);
                if jac >= request.quotas.max_redundancy_jaccard_bps {
                    redundant_of = Some((prev_id.clone(), jac));
                    break;
                }
            }
        }

        let quota_exceeded = if cand.is_critical {
            quota_used_cautionary >= request.quotas.max_cautionary_items
        } else {
            match cand.row.level {
                MemoryLevel::Procedural => quota_used_proc >= request.quotas.max_procedural_items,
                MemoryLevel::Episodic => quota_used_epis >= request.quotas.max_episodic_items,
                MemoryLevel::Semantic => quota_used_sem >= request.quotas.max_semantic_items,
                MemoryLevel::Working => quota_used_work >= request.quotas.max_working_items,
            }
        };

        let budget_would_exceed = selected_rows.len() >= request.budgets.max_items
            || actual_tokens.saturating_add(cand.est_tokens) > request.budgets.max_tokens
            || actual_bytes.saturating_add(cand.est_bytes) > request.budgets.max_bytes;

        // Constitutional rule: NEVER silently drop a critical/cautionary/contradiction item to fit
        // a tight budget or quota — refuse fail-closed with BudgetExceeded!
        if cand.is_critical && (budget_would_exceed || quota_exceeded) {
            return Err(MemoryError::BudgetExceeded {
                bound: "critical_safety_preservation_budget",
                observed: (actual_tokens.saturating_add(cand.est_tokens)) as usize,
                maximum: request.budgets.max_tokens as usize,
            });
        }

        let handle_id = format!("hydrate:{}", cand.row.memory_id);
        let (decision, what_would_change) = if let Some((dup_id, jac)) = redundant_of {
            omitted_classes.insert(class_label.clone());
            *class_omitted_counts.entry(class_label).or_insert(0) += 1;
            let mut cost = BudgetVector::ZERO;
            cost.tokens = cand.est_tokens;
            cost.bytes = cand.est_bytes;
            cost.storage_operations = 1;
            expansion_handles.push(ExpansionHandle {
                handle: handle_id.clone(),
                purpose: format!(
                    "hydrate redundant optional memory '{}' (overlap {jac}bps with '{dup_id}')",
                    cand.row.memory_id
                ),
                estimated_cost: cost,
            });
            (
                SelectionDecision::OmittedRedundant {
                    duplicate_of: dup_id.clone(),
                    jaccard_bps: jac,
                    handle_id,
                },
                format!(
                    "would enter if redundancy threshold > {jac}bps or higher-ranked '{dup_id}' retired"
                ),
            )
        } else if quota_exceeded {
            omitted_classes.insert(class_label.clone());
            *class_omitted_counts.entry(class_label).or_insert(0) += 1;
            let mut cost = BudgetVector::ZERO;
            cost.tokens = cand.est_tokens;
            cost.bytes = cand.est_bytes;
            cost.storage_operations = 1;
            expansion_handles.push(ExpansionHandle {
                handle: handle_id.clone(),
                purpose: format!(
                    "hydrate quota-omitted {} memory '{}'",
                    cand.row.level.as_str(),
                    cand.row.memory_id
                ),
                estimated_cost: cost,
            });
            (
                SelectionDecision::OmittedQuota { handle_id },
                format!(
                    "would enter if {} category quota increased or composite_score > {}",
                    cand.row.level.as_str(),
                    cand.composite_score_bps
                ),
            )
        } else if budget_would_exceed {
            hit_budget = true;
            omitted_classes.insert(class_label.clone());
            *class_omitted_counts.entry(class_label).or_insert(0) += 1;
            let mut cost = BudgetVector::ZERO;
            cost.tokens = cand.est_tokens;
            cost.bytes = cand.est_bytes;
            cost.storage_operations = 1;
            expansion_handles.push(ExpansionHandle {
                handle: handle_id.clone(),
                purpose: format!(
                    "hydrate budget-omitted memory '{}' ({} tokens, {} bytes)",
                    cand.row.memory_id, cand.est_tokens, cand.est_bytes
                ),
                estimated_cost: cost,
            });
            (
                SelectionDecision::OmittedBudget { handle_id },
                format!(
                    "would enter if max_tokens >= {} and max_bytes >= {} and max_items > {}",
                    actual_tokens.saturating_add(cand.est_tokens),
                    actual_bytes.saturating_add(cand.est_bytes),
                    selected_rows.len()
                ),
            )
        } else {
            selected_rows.push(cand.row.clone());
            selected_token_sets.push((cand.row.memory_id.clone(), cand.tokens));
            selected_classes.insert(class_label);
            actual_tokens = actual_tokens.saturating_add(cand.est_tokens);
            actual_bytes = actual_bytes.saturating_add(cand.est_bytes);
            if cand.is_critical {
                quota_used_cautionary += 1;
            } else {
                match cand.row.level {
                    MemoryLevel::Procedural => quota_used_proc += 1,
                    MemoryLevel::Episodic => quota_used_epis += 1,
                    MemoryLevel::Semantic => quota_used_sem += 1,
                    MemoryLevel::Working => quota_used_work += 1,
                }
            }
            let rank = selected_rows.len();
            let reason = if cand.is_critical {
                "selected in lossless critical/cautionary class (cannot be dropped by budget/redundancy)"
                    .to_owned()
            } else {
                format!(
                    "selected at rank #{rank} (composite={}bps = rel:{} + fresh:{} + imp:{} - trauma:{})",
                    cand.composite_score_bps,
                    cand.relevance_bps,
                    cand.freshness_bps,
                    cand.importance_bps,
                    cand.trauma_penalty_bps
                )
            };
            (SelectionDecision::Selected { rank }, reason)
        };

        score_ledger.push(ContextScoreLedgerEntry {
            memory_id: cand.row.memory_id.clone(),
            row_digest: cand.row.row_digest,
            level: cand.row.level,
            kind: cand.row.kind,
            is_critical_class: cand.is_critical,
            has_active_contradiction: cand.has_active_contradiction,
            stale_or_invalidated: cand.stale_or_invalidated,
            relevance_bps: cand.relevance_bps,
            freshness_bps: cand.freshness_bps,
            importance_bps: cand.importance_bps,
            cautionary_bonus_bps: cand.cautionary_bonus_bps,
            trauma_penalty_bps: cand.trauma_penalty_bps,
            composite_score_bps: cand.composite_score_bps,
            estimated_tokens: cand.est_tokens,
            estimated_bytes: cand.est_bytes,
            decision,
            what_would_change,
        });
    }

    // 4. Compute deterministic byte-stable `pack_hash` over anchor, tie-break, selected rows, and ledger!
    let pack_hash = compute_pack_hash(
        CONTEXT_PACK_VERSION,
        &request.pack_id,
        &request.view_id,
        anchor,
        &selected_rows,
        &score_ledger,
        actual_tokens,
        actual_bytes,
    )?;

    // 5. Build and validate native `fss_core::SemanticCompressionReceipt`!
    let mut completeness = Vec::with_capacity(class_seen.len());
    for domain in &class_seen {
        let omitted_count = *class_omitted_counts.get(domain).unwrap_or(&0);
        completeness.push(CompressionCompleteness {
            domain: domain.clone(),
            state: if omitted_count == 0 {
                Completeness::Complete
            } else {
                Completeness::Bounded
            },
            omitted_count,
        });
    }
    let stop_reason = if omitted_classes.is_empty() {
        CompressionStopReason::Complete
    } else if hit_budget {
        CompressionStopReason::HardBudget
    } else {
        CompressionStopReason::TargetBudget
    };

    let compression_receipt = SemanticCompressionReceipt {
        receipt_id: format!("rcpt:{}", request.pack_id),
        source_anchor: anchor.clone(),
        view_id: request.view_id.clone(),
        target_tokens: request.budgets.max_tokens,
        selected_classes,
        omitted_classes,
        transforms: Vec::new(),
        completeness,
        critical_preservation: CriticalPreservation {
            known_critical_items,
            omitted_critical_items: 0,
            omitted_invalidations: 0,
            omitted_contradictions: 0,
        },
        actual_tokens,
        actual_bytes,
        expansion_handles,
        selection_frontier_digest: Some(pack_hash),
        stop_reason,
        output_digest: pack_hash,
    };
    compression_receipt.validate().map_err(|e| {
        MemoryError::InvalidInput(format!("SemanticCompressionReceipt invalid: {e}"))
    })?;

    Ok(DeterministicContextPack {
        format_version: CONTEXT_PACK_VERSION,
        pack_id: request.pack_id.clone(),
        view_id: request.view_id.clone(),
        anchor: anchor.clone(),
        tie_break_rule: CONTEXT_PACK_TIE_BREAK_RULE.to_owned(),
        selected_rows,
        score_ledger,
        compression_receipt,
        actual_tokens,
        actual_bytes,
        work_units_used: work_used,
        certifies_physical_absence: false,
        grants_effect_authority: false,
        mutates_policy_or_truth: false,
        pack_hash,
    })
}

#[allow(clippy::too_many_arguments)]
fn compute_pack_hash(
    format_version: u32,
    pack_id: &str,
    view_id: &str,
    anchor: &LedgerAnchor,
    selected_rows: &[MemoryRow],
    score_ledger: &[ContextScoreLedgerEntry],
    actual_tokens: u64,
    actual_bytes: u64,
) -> Result<ContentDigest, MemoryError> {
    let mut enc = CanonicalEncoder::new();
    enc.text(CONTEXT_PACK_DIGEST_DOMAIN);
    enc.u32(format_version);
    enc.text(pack_id);
    enc.text(view_id);
    encode_anchor(&mut enc, anchor);
    enc.text(CONTEXT_PACK_TIE_BREAK_RULE);
    enc.u64(selected_rows.len() as u64);
    for row in selected_rows {
        enc.digest(row.row_digest);
    }
    enc.u64(score_ledger.len() as u64);
    for entry in score_ledger {
        entry.encode_body(&mut enc);
    }
    enc.u64(actual_tokens);
    enc.u64(actual_bytes);
    let bytes = enc
        .finish_checked()
        .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
    Ok(ContentDigest::sha256(&bytes))
}

impl DeterministicContextPack {
    /// Returns the `FSS-109` durable envelope format specification (`FSSPCK01` v1).
    #[must_use]
    pub fn durable_format() -> DurableFormat {
        DurableFormat::canonical(
            &CONTEXT_PACK_MAGIC,
            CONTEXT_PACK_VERSION,
            MAX_CONTEXT_PACK_WIRE_BYTES,
        )
    }

    /// Serializes this context pack (selected rows, score ledger, anchor, metadata, and pack hash)
    /// into a bounded checksummed `FSS-109` `FSSPCK01` v1 envelope.
    pub fn to_wire_bytes(&self) -> Result<Vec<u8>, MemoryError> {
        let mut enc = CanonicalEncoder::new();
        enc.u32(self.format_version);
        enc.text(&self.pack_id);
        enc.text(&self.view_id);
        encode_anchor(&mut enc, &self.anchor);
        enc.text(&self.tie_break_rule);
        enc.u64(self.selected_rows.len() as u64);
        for row in &self.selected_rows {
            let rw = row.to_wire_bytes()?;
            enc.bytes(&rw);
        }
        enc.u64(self.score_ledger.len() as u64);
        for entry in &self.score_ledger {
            entry.encode_body(&mut enc);
        }
        enc.u64(self.compression_receipt.target_tokens);
        enc.u64(self.actual_tokens);
        enc.u64(self.actual_bytes);
        enc.u32(self.work_units_used);
        enc.bool(self.certifies_physical_absence);
        enc.bool(self.grants_effect_authority);
        enc.bool(self.mutates_policy_or_truth);
        enc.digest(self.pack_hash);
        let payload = enc
            .finish_checked()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        Ok(Self::durable_format().encode(&payload)?)
    }

    /// Decodes, verifies checksums & `pack_hash`, reconstructs and validates
    /// `SemanticCompressionReceipt`, and enforces zero authority fail-closed!
    pub fn from_wire_bytes(raw: &[u8]) -> Result<Self, MemoryError> {
        let frame = Self::durable_format().decode(raw)?;
        let map_e = |e: fss_core::ContractError| MemoryError::MalformedWire(e.to_string());
        let mut dec = CanonicalDecoder::new(frame.payload());

        let format_version = dec.u32().map_err(map_e)?;
        if format_version != CONTEXT_PACK_VERSION {
            return Err(MemoryError::Durable(DurableError::UnknownVersion {
                expected_min: CONTEXT_PACK_VERSION,
                expected_max: CONTEXT_PACK_VERSION,
                actual: format_version,
            }));
        }
        let pack_id = dec.text().map_err(map_e)?.to_owned();
        validate_token_id("pack_id", &pack_id)?;
        let view_id = dec.text().map_err(map_e)?.to_owned();
        validate_token_id("view_id", &view_id)?;
        let anchor = decode_anchor(&mut dec)?;
        let tie_break_rule = dec.text().map_err(map_e)?.to_owned();

        let sel_len = usize::try_from(dec.u64().map_err(map_e)?)
            .map_err(|_| MemoryError::MalformedWire("selected_rows len overflow".to_owned()))?;
        if sel_len > MAX_CONTEXT_PACK_ITEMS {
            return Err(MemoryError::BudgetExceeded {
                bound: "MAX_CONTEXT_PACK_ITEMS",
                observed: sel_len,
                maximum: MAX_CONTEXT_PACK_ITEMS,
            });
        }
        let mut selected_rows = Vec::with_capacity(sel_len);
        for _ in 0..sel_len {
            let rw = dec.bytes().map_err(map_e)?;
            selected_rows.push(MemoryRow::from_wire_bytes(rw)?);
        }

        let led_len = usize::try_from(dec.u64().map_err(map_e)?)
            .map_err(|_| MemoryError::MalformedWire("score_ledger len overflow".to_owned()))?;
        if led_len > 4096 {
            return Err(MemoryError::BudgetExceeded {
                bound: "score_ledger",
                observed: led_len,
                maximum: 4096,
            });
        }
        let mut score_ledger = Vec::with_capacity(led_len);
        for _ in 0..led_len {
            score_ledger.push(ContextScoreLedgerEntry::decode_body(&mut dec)?);
        }

        let target_tokens = dec.u64().map_err(map_e)?;
        let actual_tokens = dec.u64().map_err(map_e)?;
        let actual_bytes = dec.u64().map_err(map_e)?;
        let work_units_used = dec.u32().map_err(map_e)?;
        let certifies_physical_absence = dec.bool().map_err(map_e)?;
        let grants_effect_authority = dec.bool().map_err(map_e)?;
        let mutates_policy_or_truth = dec.bool().map_err(map_e)?;
        if certifies_physical_absence || grants_effect_authority || mutates_policy_or_truth {
            return Err(MemoryError::AuthorityRefused(
                "decoded context pack illegally claimed absence certification or effect/policy authority"
                    .to_owned(),
            ));
        }
        let pack_hash = dec.digest().map_err(map_e)?;
        dec.ensure_finished().map_err(map_e)?;

        let recomputed = compute_pack_hash(
            format_version,
            &pack_id,
            &view_id,
            &anchor,
            &selected_rows,
            &score_ledger,
            actual_tokens,
            actual_bytes,
        )?;
        if recomputed != pack_hash {
            return Err(MemoryError::Durable(DurableError::ChecksumMismatch {
                expected: pack_hash,
                actual: recomputed,
            }));
        }

        // Deterministically reconstruct and validate the `SemanticCompressionReceipt` from the ledger!
        let mut selected_classes = BTreeSet::new();
        let mut omitted_classes = BTreeSet::new();
        let mut class_seen = BTreeSet::new();
        let mut class_omitted: BTreeMap<String, u64> = BTreeMap::new();
        let mut expansion_handles = Vec::new();
        let mut known_critical = 0_u64;
        let mut hit_budget = false;

        for e in &score_ledger {
            if e.is_critical_class {
                known_critical += 1;
            }
            let cls = if e.is_critical_class {
                "memory:critical_cautionary".to_owned()
            } else {
                format!("memory:{}", e.level.as_str())
            };
            class_seen.insert(cls.clone());
            match &e.decision {
                SelectionDecision::Selected { .. } => {
                    selected_classes.insert(cls);
                }
                SelectionDecision::OmittedBudget { handle_id } => {
                    hit_budget = true;
                    omitted_classes.insert(cls.clone());
                    *class_omitted.entry(cls).or_insert(0) += 1;
                    let mut cost = BudgetVector::ZERO;
                    cost.tokens = e.estimated_tokens;
                    cost.bytes = e.estimated_bytes;
                    cost.storage_operations = 1;
                    expansion_handles.push(ExpansionHandle {
                        handle: handle_id.clone(),
                        purpose: format!(
                            "hydrate budget-omitted memory '{}' ({} tokens, {} bytes)",
                            e.memory_id, e.estimated_tokens, e.estimated_bytes
                        ),
                        estimated_cost: cost,
                    });
                }
                SelectionDecision::OmittedQuota { handle_id } => {
                    omitted_classes.insert(cls.clone());
                    *class_omitted.entry(cls).or_insert(0) += 1;
                    let mut cost = BudgetVector::ZERO;
                    cost.tokens = e.estimated_tokens;
                    cost.bytes = e.estimated_bytes;
                    cost.storage_operations = 1;
                    expansion_handles.push(ExpansionHandle {
                        handle: handle_id.clone(),
                        purpose: format!(
                            "hydrate quota-omitted {} memory '{}'",
                            e.level.as_str(),
                            e.memory_id
                        ),
                        estimated_cost: cost,
                    });
                }
                SelectionDecision::OmittedRedundant {
                    duplicate_of,
                    jaccard_bps,
                    handle_id,
                } => {
                    omitted_classes.insert(cls.clone());
                    *class_omitted.entry(cls).or_insert(0) += 1;
                    let mut cost = BudgetVector::ZERO;
                    cost.tokens = e.estimated_tokens;
                    cost.bytes = e.estimated_bytes;
                    cost.storage_operations = 1;
                    expansion_handles.push(ExpansionHandle {
                        handle: handle_id.clone(),
                        purpose: format!(
                            "hydrate redundant optional memory '{}' (overlap {jaccard_bps}bps with '{duplicate_of}')",
                            e.memory_id
                        ),
                        estimated_cost: cost,
                    });
                }
            }
        }
        let mut completeness = Vec::with_capacity(class_seen.len());
        for domain in &class_seen {
            let omitted_count = *class_omitted.get(domain).unwrap_or(&0);
            completeness.push(CompressionCompleteness {
                domain: domain.clone(),
                state: if omitted_count == 0 {
                    Completeness::Complete
                } else {
                    Completeness::Bounded
                },
                omitted_count,
            });
        }
        let stop_reason = if omitted_classes.is_empty() {
            CompressionStopReason::Complete
        } else if hit_budget {
            CompressionStopReason::HardBudget
        } else {
            CompressionStopReason::TargetBudget
        };

        let compression_receipt = SemanticCompressionReceipt {
            receipt_id: format!("rcpt:{pack_id}"),
            source_anchor: anchor.clone(),
            view_id: view_id.clone(),
            target_tokens,
            selected_classes,
            omitted_classes,
            transforms: Vec::new(),
            completeness,
            critical_preservation: CriticalPreservation {
                known_critical_items: known_critical,
                omitted_critical_items: 0,
                omitted_invalidations: 0,
                omitted_contradictions: 0,
            },
            actual_tokens,
            actual_bytes,
            expansion_handles,
            selection_frontier_digest: Some(pack_hash),
            stop_reason,
            output_digest: pack_hash,
        };
        compression_receipt
            .validate()
            .map_err(|e| MemoryError::MalformedWire(format!("decoded receipt invalid: {e}")))?;

        Ok(Self {
            format_version,
            pack_id,
            view_id,
            anchor,
            tie_break_rule,
            selected_rows,
            score_ledger,
            compression_receipt,
            actual_tokens,
            actual_bytes,
            work_units_used,
            certifies_physical_absence,
            grants_effect_authority,
            mutates_policy_or_truth,
            pack_hash,
        })
    }
}
