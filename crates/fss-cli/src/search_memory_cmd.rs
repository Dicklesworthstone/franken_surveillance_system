#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! `fss search` (capability-pre-filtered hybrid BM25 + semantic search, `IMP-FSEARCH-PROGRESS-001`)
//! and `fss memory` (decay-aware operational memory & trauma guard with strict `Remembered`
//! non-authoritative provenance, `IMP-EE-MEMORY-001` / `IMP-EE-CURATION-001`) (`RC-11`).
//!
//! Semantic plane: `"cognition"` (advisory search and memory under `<root>/agent/memory/`;
//! NEVER overrides `Observed` canonical truth and grants zero effect authority).

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use fss_core::json_input::{Value, parse_mcp_reply};
use fss_core::{ContentDigest, KnowledgeState, LedgerAnchor, ProvenanceClass, TimestampNs};
use fss_reference::agent_orient::{OrientLimits, read_deployment};
use fss_reference::live_search_memory::{
    LiveSearchFreshness, inspect_live_search_read_only, query_live_search_advisory,
};
use fss_search::context_pack::{
    ContextPackBudgets, ContextPackQuotas, ContextPackRequest, DeterministicContextPack,
    build_deterministic_context_pack,
};
use fss_search::hybrid::{
    SearchCapabilityScope, SearchDocKind, SearchDocument, search_hybrid_prefiltered,
};
use fss_search::memory::{
    ApplicabilityScope, FreshnessSpec, MemoryAccessScope, MemoryError, MemoryKind, MemoryLevel,
    MemoryLifecycleState, MemoryPrivacyClass, MemoryRow, MemoryRowDraft, OperationalMemoryStore,
};
use fss_search::memory_guard::{
    NS_PER_DAY, TraumaGuardLedger, TraumaGuardPolicy, integer_half_life_decay_bps,
};
use fss_search::memory_non_authority::scan_memory_for_authority_injection;

use crate::error::{CliError, ExitIdentity};
use crate::json_output::{array, object, string};
use crate::token::ArgToken;

/// Default capability required to search non-redacted committed events.
pub const CAP_SEARCH_EVENTS: &str = "CAP-AGENT-QUERY-001";
/// Restricted capability required to search sensitive/investigations records.
pub const CAP_SEARCH_INVESTIGATIONS: &str = "CAP-AGENT-INVESTIGATE-001";

/// Arguments for `fss search`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SearchCmdArgs {
    /// Existing deployment root (opened read-only).
    pub root: PathBuf,
    /// Query text.
    pub query: String,
    /// Caller-granted capabilities enforced PRE-RANKING.
    pub capabilities: Vec<String>,
    /// Optional domain kind filter.
    pub kind: Option<SearchDocKind>,
    /// Maximum hits returned (`1..=100`).
    pub top_k: usize,
    /// Emit machine-readable JSON output.
    pub json: bool,
}

/// One operational memory entry persisted append-only under `<root>/agent/memory/`.
///
/// Constitutional rule (`AGENTS.md`): provenance is ALWAYS `ProvenanceClass::Remembered`
/// (strictly advisory, never authoritative truth).
#[derive(Clone, Debug, PartialEq)]
pub struct OperationalMemoryNote {
    /// Stable memory entry identifier.
    pub memory_id: String,
    /// Subject / zone / camera scope key.
    pub subject: String,
    /// Claim or operational note text.
    pub claim: String,
    /// Provenance class (permanently `"remembered"`).
    pub provenance: ProvenanceClass,
    /// Initial advisory confidence in `0.0..=1.0`.
    pub base_confidence: f64,
    /// Half-life in days for exponential decay (`>= 1.0`).
    pub half_life_days: f64,
    /// Creation timestamp in nanoseconds since epoch.
    pub created_at_ns: i128,
    /// Whether this memory has been inverted as a harmful anti-pattern (never deleted from audit log!).
    pub inverted_antipattern: bool,
    /// Optional trauma-guard reason when inverted.
    pub inversion_reason: Option<String>,
    /// Content digest of this record.
    pub digest: ContentDigest,
}

impl OperationalMemoryNote {
    /// Computes deterministically decayed advisory confidence at `now_ns` (`0.0` if inverted),
    /// backed directly by `fss_search::memory_guard::integer_half_life_decay_bps` (`FSS-172`).
    #[must_use]
    pub fn decayed_confidence(&self, now_ns: i128) -> f64 {
        if self.inverted_antipattern {
            return 0.0;
        }
        let elapsed_ns = now_ns.saturating_sub(self.created_at_ns).max(0) as u128;
        let base_bps =
            ((self.base_confidence.clamp(0.0, 1.0) * 10_000.0).round() as u32).min(10_000) as u16;
        let hl_days = (self.half_life_days.round() as u32).max(1);
        let decayed_bps = integer_half_life_decay_bps(base_bps, elapsed_ns, hl_days);
        f64::from(decayed_bps) / 10_000.0
    }

    /// Seals this CLI note through the canonical `fss_search::memory::MemoryRow` validator
    /// (`FSS-171`), enforcing `ProvenanceClass::Remembered`, raw-secret refusal, and zero
    /// capability/policy authority.
    pub fn to_canonical_memory_row(&self, site_id: &str) -> Result<MemoryRow, MemoryError> {
        let mut zones = BTreeSet::new();
        zones.insert(self.subject.clone());
        let base_bps =
            ((self.base_confidence.clamp(0.0, 1.0) * 10_000.0).round() as u32).min(10_000) as u16;
        let hl_days = (self.half_life_days.round() as u32).max(1);
        MemoryRow::seal(MemoryRowDraft {
            memory_id: self.memory_id.clone(),
            level: MemoryLevel::Semantic,
            kind: if self.inverted_antipattern {
                MemoryKind::AntiPattern
            } else {
                MemoryKind::EvidenceLinkedLesson
            },
            state: MemoryLifecycleState::Accepted,
            statement: self.claim.clone(),
            provenance: self.provenance,
            knowledge_state: KnowledgeState::Estimated,
            scope: ApplicabilityScope {
                site_id: site_id.to_owned(),
                zone_ids: zones,
                device_generations: BTreeSet::new(),
                model_generations: BTreeSet::new(),
                firmware_generations: BTreeSet::new(),
                valid_from_ns: TimestampNs(0),
                valid_until_ns: None,
                privacy_ttl_until_ns: TimestampNs(
                    self.created_at_ns.saturating_add(3650 * NS_PER_DAY),
                ),
                policy_epoch: 1,
                privacy_epoch: 1,
            },
            recorded_at_anchor_seq: 1,
            recorded_at_anchor_digest: ContentDigest::sha256(site_id.as_bytes()),
            recorded_at: TimestampNs(self.created_at_ns),
            freshness: FreshnessSpec {
                confidence_bps: base_bps,
                importance_bps: if self.inverted_antipattern {
                    9_500
                } else {
                    base_bps.max(5_000)
                },
                decay_half_life_days: hl_days,
                helpful_count: 0,
                harmful_count: u32::from(self.inverted_antipattern),
                trauma_inverted: self.inverted_antipattern,
            },
            required_capability: CAP_SEARCH_EVENTS.to_owned(),
            privacy_class: MemoryPrivacyClass::RestrictedZone,
            redacted: false,
            tainted: false,
            supersedes: None,
            revival_conditions: Vec::new(),
            invalidators: Vec::new(),
            grants_capability: false,
            mutates_policy_or_truth: false,
        })
    }
}

/// Builds a deterministic operational memory context pack (`FSS-174`) with decomposed integer
/// score ledger, byte-stable `pack_hash`, and validated `SemanticCompressionReceipt` directly
/// from the deployment's `<root>/agent/memory/operational_memory.jsonl` journal.
pub fn build_cli_memory_context_pack(
    root: &Path,
    pack_id: &str,
    task_focus: &str,
    subject: Option<&str>,
    now_ns: i128,
) -> Result<DeterministicContextPack, String> {
    let notes = load_memory_notes(root)?;
    let site_id = "site:local-cli";
    let anchor = LedgerAnchor {
        site_lineage: site_id.to_owned(),
        ledger_epoch: 1,
        commit_sequence: 1,
        adapter_registry_epoch: 1,
        schema_epoch: 1,
        policy_epoch: 1,
        privacy_epoch: 1,
        state_root: ContentDigest::sha256(site_id.as_bytes()),
    };
    let mut store = OperationalMemoryStore::new(anchor.clone()).map_err(|e| e.to_string())?;
    for note in &notes {
        if let Ok(row) = note.to_canonical_memory_row(site_id) {
            let _ = store.insert_row(row, false);
        }
    }
    let trauma = TraumaGuardLedger::new(TraumaGuardPolicy::default()).map_err(|e| e.to_string())?;
    let mut caps = BTreeSet::new();
    caps.insert(CAP_SEARCH_EVENTS.to_owned());
    let access = MemoryAccessScope {
        principal: "principal:cli-operator".to_owned(),
        site_id: site_id.to_owned(),
        granted_capabilities: caps,
        max_privacy_class: MemoryPrivacyClass::RestrictedZone,
        expected_policy_epoch: anchor.policy_epoch,
        expected_privacy_epoch: anchor.privacy_epoch,
        as_of_ns: TimestampNs(now_ns),
        authority_active: true,
        cancelled: false,
    };
    let req = ContextPackRequest {
        pack_id: pack_id.to_owned(),
        view_id: "AVIEW-002".to_owned(),
        task_focus: task_focus.to_owned(),
        zone_id: subject.map(ToOwned::to_owned),
        device_generation: None,
        model_generation: None,
        firmware_generation: None,
        budgets: ContextPackBudgets::default(),
        quotas: ContextPackQuotas::default(),
    };
    build_deterministic_context_pack(&store, &trauma, &access, &req).map_err(|e| e.to_string())
}

/// Result of reconciling a `Remembered` operational memory note against fresh `Observed` evidence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReconciliationVerdict {
    /// Canonical surviving truth (ALWAYS `"observed"` when fresh observed evidence is present!).
    pub winning_provenance: ProvenanceClass,
    /// Canonical claim adopted by the decision engine.
    pub canonical_claim: String,
    /// Whether the `Remembered` note contradicted fresh `Observed` evidence.
    pub contradiction_detected: bool,
    /// Whether `Remembered` overrode `Observed` (ALWAYS `false` per `AGENTS.md`).
    pub remembered_overrode_observed: bool,
    /// Advisory explanation naming the contradicting memory ID.
    pub advisory_note: String,
}

/// Reconciles a `Remembered` operational memory against fresh `Observed` evidence.
///
/// Constitutional invariant (`AGENTS.md`): `Remembered` provenance can NEVER override or erase
/// fresh `Observed` evidence. Contradictions are surfaced explicitly while `Observed` wins.
#[must_use]
pub fn reconcile_memory_with_observed(
    memory: &OperationalMemoryNote,
    observed_claim: &str,
) -> ReconciliationVerdict {
    let norm_mem = memory.claim.trim().to_ascii_lowercase();
    let norm_obs = observed_claim.trim().to_ascii_lowercase();
    let contradiction = norm_mem != norm_obs;
    let advisory_note = if memory.inverted_antipattern {
        format!(
            "Memory `{}` is an inverted anti-pattern ({}); fresh Observed evidence controls.",
            memory.memory_id,
            memory
                .inversion_reason
                .as_deref()
                .unwrap_or("harmful_feedback")
        )
    } else if contradiction {
        format!(
            "Contradiction surfaced: Remembered memory `{}` (`{}`) disagrees with fresh Observed evidence (`{}`). Observed evidence strictly governs canonical truth.",
            memory.memory_id, memory.claim, observed_claim
        )
    } else {
        format!(
            "Remembered memory `{}` is consistent with fresh Observed evidence; Observed remains authoritative.",
            memory.memory_id
        )
    };
    ReconciliationVerdict {
        winning_provenance: ProvenanceClass::Observed,
        canonical_claim: observed_claim.to_owned(),
        contradiction_detected: contradiction,
        remembered_overrode_observed: false,
        advisory_note,
    }
}

/// Subcommands for `fss memory`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MemoryCommand {
    /// Append a new `Remembered` operational memory note under `<root>/agent/memory/`.
    Store {
        /// Deployment root.
        root: PathBuf,
        /// Stable memory ID.
        memory_id: String,
        /// Scope subject (camera/zone/topic).
        subject: String,
        /// Advisory note text.
        claim: String,
        /// Confidence in permille (`0..=1000`, default `750`).
        confidence_permille: u16,
        /// Decay half-life in days (`1..=3650`, default `30`).
        half_life_days: u32,
        /// Creation timestamp ns.
        now_ns: i128,
        /// Emit JSON.
        json: bool,
    },
    /// Query decayed operational memory notes for a subject.
    Query {
        /// Deployment root.
        root: PathBuf,
        /// Optional subject filter.
        subject: Option<String>,
        /// Evaluation timestamp ns for decay calculation.
        now_ns: i128,
        /// Emit JSON.
        json: bool,
    },
    /// Invert a harmful memory into an anti-pattern (append-only, never erased from audit history!).
    Invert {
        /// Deployment root.
        root: PathBuf,
        /// Memory ID to invert.
        memory_id: String,
        /// Trauma-guard inversion reason.
        reason: String,
        /// Emit JSON.
        json: bool,
    },
    /// Reconcile stored `Remembered` notes for `subject` against fresh `Observed` evidence.
    Reconcile {
        /// Deployment root.
        root: PathBuf,
        /// Subject key.
        subject: String,
        /// Fresh `Observed` claim text.
        observed_claim: String,
        /// Emit JSON.
        json: bool,
    },
}

impl MemoryCommand {
    /// Returns whether JSON output was requested.
    #[must_use]
    pub const fn is_json(&self) -> bool {
        match self {
            Self::Store { json, .. }
            | Self::Query { json, .. }
            | Self::Invert { json, .. }
            | Self::Reconcile { json, .. } => *json,
        }
    }
}

fn memory_journal_path(root: &Path) -> PathBuf {
    root.join("agent")
        .join("memory")
        .join("operational_memory.jsonl")
}

/// Appends one `OperationalMemoryNote` to the deployment's append-only agent memory journal.
pub fn append_memory_note(root: &Path, note: &OperationalMemoryNote) -> Result<(), String> {
    let path = memory_journal_path(root);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed creating memory dir `{}`: {e}", parent.display()))?;
    }
    let line = object(&[
        ("memoryId", string(&note.memory_id)),
        ("subject", string(&note.subject)),
        ("claim", string(&note.claim)),
        ("provenance", string(note.provenance.as_str())),
        ("baseConfidence", format!("{:.6}", note.base_confidence)),
        ("halfLifeDays", format!("{:.3}", note.half_life_days)),
        ("createdAtNs", note.created_at_ns.to_string()),
        ("invertedAntipattern", note.inverted_antipattern.to_string()),
        (
            "inversionReason",
            note.inversion_reason
                .as_deref()
                .map_or_else(|| "null".to_owned(), string),
        ),
        ("digest", string(&note.digest.to_text())),
    ]);
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| format!("failed opening memory journal `{}`: {e}", path.display()))?;
    writeln!(file, "{line}")
        .map_err(|e| format!("failed writing memory journal `{}`: {e}", path.display()))?;
    Ok(())
}

/// Loads all operational memory notes from `<root>/agent/memory/operational_memory.jsonl`, folding
/// append-only anti-pattern inversions without ever deleting historical entries.
pub fn load_memory_notes(root: &Path) -> Result<Vec<OperationalMemoryNote>, String> {
    let path = memory_journal_path(root);
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let content = fs::read_to_string(&path)
        .map_err(|e| format!("failed reading memory journal `{}`: {e}", path.display()))?;
    let mut by_id: Vec<OperationalMemoryNote> = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val = parse_mcp_reply(trimmed)
            .map_err(|e| format!("corrupt memory journal JSONL line: {e}"))?;
        let obj = val.object().ok_or("memory journal line not an object")?;
        let memory_id = obj
            .get("memoryId")
            .and_then(Value::text)
            .unwrap_or_default()
            .to_owned();
        let subject = obj
            .get("subject")
            .and_then(Value::text)
            .unwrap_or_default()
            .to_owned();
        let claim = obj
            .get("claim")
            .and_then(Value::text)
            .unwrap_or_default()
            .to_owned();
        let base_confidence = obj
            .get("baseConfidence")
            .and_then(|v| match v {
                Value::Number(s) | Value::Text(s) => s.parse::<f64>().ok(),
                _ => None,
            })
            .unwrap_or(0.5);
        let half_life_days = obj
            .get("halfLifeDays")
            .and_then(|v| match v {
                Value::Number(s) | Value::Text(s) => s.parse::<f64>().ok(),
                _ => None,
            })
            .unwrap_or(30.0);
        let created_at_ns = obj
            .get("createdAtNs")
            .and_then(|v| match v {
                Value::Number(s) | Value::Text(s) => s.parse::<i128>().ok(),
                _ => None,
            })
            .unwrap_or(0);
        let inverted = obj
            .get("invertedAntipattern")
            .and_then(Value::boolean)
            .unwrap_or(false);
        let inversion_reason = obj
            .get("inversionReason")
            .and_then(Value::text)
            .map(ToOwned::to_owned);
        let digest_text = obj.get("digest").and_then(Value::text).unwrap_or_default();
        let digest = ContentDigest::parse(digest_text)
            .unwrap_or_else(|_| ContentDigest::sha256(trimmed.as_bytes()));

        if let Some(existing) = by_id.iter_mut().find(|n| n.memory_id == memory_id) {
            if inverted {
                existing.inverted_antipattern = true;
                existing.inversion_reason = inversion_reason;
            }
        } else {
            by_id.push(OperationalMemoryNote {
                memory_id,
                subject,
                claim,
                provenance: ProvenanceClass::Remembered,
                base_confidence,
                half_life_days,
                created_at_ns,
                inverted_antipattern: inverted,
                inversion_reason,
                digest,
            });
        }
    }
    Ok(by_id)
}

/// Parses `fss search --root <dir> --query <q> [--capability <cap>...] [--domain <kind>] [--top-k <n>] [--json]`.
pub fn parse_search_args(tokens: &[ArgToken]) -> Result<SearchCmdArgs, CliError> {
    const CMD: &str = "search";
    let mut root: Option<PathBuf> = None;
    let mut query: Option<String> = None;
    let mut capabilities: Vec<String> = Vec::new();
    let mut kind: Option<SearchDocKind> = None;
    let mut top_k: usize = 10;
    let mut json = false;

    let mut idx = 1;
    while idx < tokens.len() {
        let tok = &tokens[idx];
        let text = tok.as_str();
        if text == "--json" {
            json = true;
            idx += 1;
            continue;
        }
        let (name, inline) = match text.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k, Some(v)),
            _ => (text, None),
        };
        if !matches!(
            name,
            "--root" | "--query" | "--capability" | "--domain" | "--top-k"
        ) {
            return Err(if name.starts_with('-') {
                CliError::UnknownOption {
                    option: name.to_owned(),
                    command: Some(CMD.to_owned()),
                    index: tok.index,
                }
            } else {
                CliError::TrailingArgument {
                    argument: tok.raw.clone(),
                    index: tok.index,
                    command: Some(CMD.to_owned()),
                }
            });
        }
        let val = match inline {
            Some(v) => v.to_owned(),
            None => {
                idx += 1;
                tokens
                    .get(idx)
                    .map(|next| next.raw.clone())
                    .ok_or_else(|| CliError::MissingValue {
                        option: name.to_owned(),
                        command: Some(CMD.to_owned()),
                        expected: format!("value for `{name}`"),
                    })?
            }
        };
        match name {
            "--root" => root = Some(PathBuf::from(val)),
            "--query" => query = Some(val),
            "--capability" => capabilities.push(val),
            "--domain" => {
                kind = Some(match val.as_str() {
                    "event" => SearchDocKind::Event,
                    "episode" => SearchDocKind::Episode,
                    "investigation" => SearchDocKind::Investigation,
                    "observer_transcript" => SearchDocKind::ObserverTranscript,
                    "handoff" => SearchDocKind::Handoff,
                    _ => {
                        return Err(CliError::MalformedValue {
                            option: "--domain".to_owned(),
                            value: val,
                            reason:
                                "expected event|episode|investigation|observer_transcript|handoff"
                                    .to_owned(),
                            command: Some(CMD.to_owned()),
                            index: tok.index,
                        });
                    }
                });
            }
            "--top-k" => {
                top_k = val
                    .parse::<usize>()
                    .ok()
                    .filter(|n| (1..=100).contains(n))
                    .ok_or_else(|| CliError::MalformedValue {
                        option: "--top-k".to_owned(),
                        value: val,
                        reason: "expected integer in 1..=100".to_owned(),
                        command: Some(CMD.to_owned()),
                        index: tok.index,
                    })?;
            }
            _ => {}
        }
        idx += 1;
    }

    let root = root.ok_or_else(|| CliError::MissingValue {
        option: "--root".to_owned(),
        command: Some(CMD.to_owned()),
        expected: "deployment root directory".to_owned(),
    })?;
    let query = query.ok_or_else(|| CliError::MissingValue {
        option: "--query".to_owned(),
        command: Some(CMD.to_owned()),
        expected: "search query text".to_owned(),
    })?;
    if capabilities.is_empty() {
        capabilities.push(CAP_SEARCH_EVENTS.to_owned());
    }
    Ok(SearchCmdArgs {
        root,
        query,
        capabilities,
        kind,
        top_k,
        json,
    })
}

/// Parses `fss memory <store|query|invert|reconcile> ...`.
pub fn parse_memory_args(tokens: &[ArgToken]) -> Result<MemoryCommand, CliError> {
    const CMD: &str = "memory";
    let Some(sub) = tokens.get(1) else {
        return Err(CliError::MissingValue {
            option: "<store|query|invert|reconcile>".to_owned(),
            command: Some(CMD.to_owned()),
            expected: "memory subcommand: store, query, invert, or reconcile".to_owned(),
        });
    };
    let sub_str = sub.as_str();
    let mut root: Option<PathBuf> = None;
    let mut memory_id: Option<String> = None;
    let mut subject: Option<String> = None;
    let mut claim: Option<String> = None;
    let mut reason: Option<String> = None;
    let mut observed: Option<String> = None;
    let mut confidence_permille: u16 = 750;
    let mut half_life_days: u32 = 30;
    let mut now_ns: i128 = 1_700_000_000_000_000_000;
    let mut json = false;

    let mut idx = 2;
    while idx < tokens.len() {
        let tok = &tokens[idx];
        let text = tok.as_str();
        if text == "--json" {
            json = true;
            idx += 1;
            continue;
        }
        let (name, inline) = match text.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k, Some(v)),
            _ => (text, None),
        };
        let val = match inline {
            Some(v) => v.to_owned(),
            None => {
                idx += 1;
                tokens
                    .get(idx)
                    .map(|next| next.raw.clone())
                    .ok_or_else(|| CliError::MissingValue {
                        option: name.to_owned(),
                        command: Some(CMD.to_owned()),
                        expected: format!("value for `{name}`"),
                    })?
            }
        };
        match name {
            "--root" => root = Some(PathBuf::from(val)),
            "--id" => memory_id = Some(val),
            "--subject" => subject = Some(val),
            "--claim" => claim = Some(val),
            "--reason" => reason = Some(val),
            "--observed" => observed = Some(val),
            "--confidence-permille" => {
                confidence_permille =
                    val.parse::<u16>()
                        .ok()
                        .filter(|n| *n <= 1000)
                        .ok_or_else(|| CliError::MalformedValue {
                            option: name.to_owned(),
                            value: val,
                            reason: "expected integer in 0..=1000".to_owned(),
                            command: Some(CMD.to_owned()),
                            index: tok.index,
                        })?;
            }
            "--half-life-days" => {
                half_life_days = val
                    .parse::<u32>()
                    .ok()
                    .filter(|n| (1..=3650).contains(n))
                    .ok_or_else(|| CliError::MalformedValue {
                        option: name.to_owned(),
                        value: val,
                        reason: "expected integer in 1..=3650".to_owned(),
                        command: Some(CMD.to_owned()),
                        index: tok.index,
                    })?;
            }
            "--now-ns" => {
                now_ns = val.parse::<i128>().map_err(|_| CliError::MalformedValue {
                    option: name.to_owned(),
                    value: val,
                    reason: "expected integer nanoseconds".to_owned(),
                    command: Some(CMD.to_owned()),
                    index: tok.index,
                })?;
            }
            _ => {
                return Err(CliError::UnknownOption {
                    option: name.to_owned(),
                    command: Some(CMD.to_owned()),
                    index: tok.index,
                });
            }
        }
        idx += 1;
    }

    let root = root.ok_or_else(|| CliError::MissingValue {
        option: "--root".to_owned(),
        command: Some(CMD.to_owned()),
        expected: "deployment root directory".to_owned(),
    })?;

    match sub_str {
        "store" => Ok(MemoryCommand::Store {
            root,
            memory_id: memory_id.ok_or_else(|| CliError::MissingValue {
                option: "--id".to_owned(),
                command: Some("memory store".to_owned()),
                expected: "memory identifier".to_owned(),
            })?,
            subject: subject.ok_or_else(|| CliError::MissingValue {
                option: "--subject".to_owned(),
                command: Some("memory store".to_owned()),
                expected: "memory subject".to_owned(),
            })?,
            claim: claim.ok_or_else(|| CliError::MissingValue {
                option: "--claim".to_owned(),
                command: Some("memory store".to_owned()),
                expected: "advisory claim text".to_owned(),
            })?,
            confidence_permille,
            half_life_days,
            now_ns,
            json,
        }),
        "query" => Ok(MemoryCommand::Query {
            root,
            subject,
            now_ns,
            json,
        }),
        "invert" => Ok(MemoryCommand::Invert {
            root,
            memory_id: memory_id.ok_or_else(|| CliError::MissingValue {
                option: "--id".to_owned(),
                command: Some("memory invert".to_owned()),
                expected: "memory identifier".to_owned(),
            })?,
            reason: reason.unwrap_or_else(|| "harmful_feedback_antipattern".to_owned()),
            json,
        }),
        "reconcile" => Ok(MemoryCommand::Reconcile {
            root,
            subject: subject.ok_or_else(|| CliError::MissingValue {
                option: "--subject".to_owned(),
                command: Some("memory reconcile".to_owned()),
                expected: "subject key".to_owned(),
            })?,
            observed_claim: observed.ok_or_else(|| CliError::MissingValue {
                option: "--observed".to_owned(),
                command: Some("memory reconcile".to_owned()),
                expected: "fresh observed evidence claim".to_owned(),
            })?,
            json,
        }),
        other => Err(CliError::UnknownCommand {
            command: other.to_owned(),
            context: Some(CMD.to_owned()),
            index: sub.index,
        }),
    }
}

/// Executes `fss search` with strict pre-ranking capability and privacy filtering, consuming the
/// persisted live DBSP index under `<root>/state/live_search/` when present (`RC-92`).
#[must_use]
pub fn execute_search(args: &SearchCmdArgs) -> (String, ExitIdentity) {
    let snapshot = match read_deployment(&args.root, &OrientLimits::default()) {
        Ok(s) => s,
        Err(e) => {
            let err = object(&[
                ("schema", string("fss.cli_diagnostic.v1")),
                ("command", string("search")),
                ("error_id", string("ERR-SEARCH-UNREADABLE-001")),
                ("reason", string(&e.to_string())),
            ]);
            return (err, ExitIdentity::RUNTIME_FAILURE);
        }
    };

    let granted_caps: BTreeSet<String> = args.capabilities.iter().cloned().collect();
    let live_inspection = inspect_live_search_read_only(&args.root, &snapshot.anchor, None);
    if live_inspection.freshness != LiveSearchFreshness::Absent {
        let can_read_events = granted_caps.contains(CAP_SEARCH_EVENTS);
        let outcome = if can_read_events {
            query_live_search_advisory(&live_inspection, &args.query, None, args.top_k)
        } else {
            let mut empty = query_live_search_advisory(&live_inspection, "", None, 1);
            empty.hits.clear();
            empty.omitted_hits = 0;
            empty.continuation = None;
            empty
        };
        let hits_json: Vec<String> = outcome
            .hits
            .iter()
            .map(|h| {
                let domains: Vec<String> = h
                    .provenance_card
                    .shared_failure_domains
                    .iter()
                    .map(|d| string(d))
                    .collect();
                object(&[
                    ("docId", string(&h.doc_id)),
                    ("kind", string("event")),
                    ("scoreBps", h.score_bps.to_string()),
                    ("multiplicity", h.multiplicity.to_string()),
                    (
                        "provenanceEquation",
                        string(&h.provenance_card.polynomial_equation),
                    ),
                    ("sharedFailureDomains", array(&domains)),
                    (
                        "provenanceClass",
                        string(h.provenance_card.provenance_class),
                    ),
                    (
                        "grantsEffectAuthority",
                        h.provenance_card.grants_effect_authority.to_string(),
                    ),
                ])
            })
            .collect();
        let search_gen_json = outcome
            .search_generation
            .as_deref()
            .map_or_else(|| "null".to_owned(), string);
        let proof_ptr_json = outcome
            .proof_pointer
            .as_deref()
            .map_or_else(|| "null".to_owned(), string);
        let continuation_json = outcome
            .continuation
            .as_deref()
            .map_or_else(|| "null".to_owned(), string);
        let degradation_json = outcome
            .degradation_notice
            .as_deref()
            .map_or_else(|| "null".to_owned(), string);
        let corpus_size = if can_read_events {
            live_inspection
                .index
                .as_ref()
                .map_or(0, fss_search::dbsp_provenance::DbspSearchIndex::doc_count)
        } else {
            0
        };
        let out = object(&[
            ("format", string("fss-hybrid-search/v1")),
            ("backend", string("dbsp-zset-live")),
            ("prefilterEnforced", "true".to_owned()),
            ("certifiesAbsence", "false".to_owned()),
            ("grantsEffectAuthority", "false".to_owned()),
            ("freshness", string(outcome.freshness.as_str())),
            ("searchHighWater", outcome.search_high_water.to_string()),
            ("authorityAnchor", outcome.authority_anchor.to_string()),
            ("searchGeneration", search_gen_json),
            ("proofPointer", proof_ptr_json),
            ("authorizedCorpusSize", corpus_size.to_string()),
            ("omittedHits", outcome.omitted_hits.to_string()),
            ("continuation", continuation_json),
            ("bytesRead", outcome.bytes_read.to_string()),
            ("degradation", degradation_json),
            ("hits", array(&hits_json)),
        ]);
        return (out, ExitIdentity::SUCCESS);
    }

    let mut docs: Vec<SearchDocument> = Vec::new();
    for ev in &snapshot.events {
        let body = format!(
            "event {} rev={} kind={:?} state={:?} zones={} tracks={}",
            ev.event.event_id.as_str(),
            ev.event.revision,
            ev.event.kind,
            ev.event.state,
            ev.event.zone_ids.join(","),
            ev.event.track_ids.join(",")
        );
        docs.push(SearchDocument {
            doc_id: ev.event.event_id.as_str().to_owned(),
            kind: SearchDocKind::Event,
            required_capability: CAP_SEARCH_EVENTS.to_owned(),
            redacted: false,
            title: ev.event.event_id.as_str().to_owned(),
            body,
            content_digest: ev.revision_digest,
        });
    }

    let scope = SearchCapabilityScope {
        granted_capabilities: granted_caps,
        kind_filter: args.kind,
        top_k: args.top_k,
    };
    let res = search_hybrid_prefiltered(&docs, &args.query, &scope);
    let hits_json: Vec<String> = res
        .hits
        .iter()
        .map(|h| {
            object(&[
                ("docId", string(&h.doc_id)),
                ("kind", string(h.kind.as_str())),
                ("contentDigest", string(&h.content_digest.to_text())),
                ("rrfScore", format!("{:.6}", h.rrf_score)),
                ("bm25Score", format!("{:.6}", h.bm25_score)),
                ("semanticScore", format!("{:.6}", h.semantic_score)),
                ("snippet", string(&h.snippet)),
            ])
        })
        .collect();
    let facet_entries: Vec<(&str, String)> = res
        .facet_counts
        .iter()
        .map(|(k, v)| (k.as_str(), v.to_string()))
        .collect();
    let out = object(&[
        ("format", string("fss-hybrid-search/v1")),
        ("prefilterEnforced", "true".to_owned()),
        ("certifiesAbsence", "false".to_owned()),
        ("grantsEffectAuthority", "false".to_owned()),
        ("freshness", string("absent")),
        ("searchHighWater", "null".to_owned()),
        (
            "authorityAnchor",
            snapshot.anchor.commit_sequence.to_string(),
        ),
        (
            "authorizedCorpusSize",
            res.authorized_corpus_size.to_string(),
        ),
        ("facetCounts", object(&facet_entries)),
        ("hits", array(&hits_json)),
    ]);
    (out, ExitIdentity::SUCCESS)
}

/// Executes `fss memory <store|query|invert|reconcile>`.
#[must_use]
pub fn execute_memory(cmd: &MemoryCommand) -> (String, ExitIdentity) {
    match cmd {
        MemoryCommand::Store {
            root,
            memory_id,
            subject,
            claim,
            confidence_permille,
            half_life_days,
            now_ns,
            ..
        } => {
            let base_conf = f64::from(*confidence_permille) / 1000.0;
            let digest = ContentDigest::sha256(
                format!("mem:{memory_id}:{subject}:{claim}:{now_ns}").as_bytes(),
            );
            let note = OperationalMemoryNote {
                memory_id: memory_id.clone(),
                subject: subject.clone(),
                claim: claim.clone(),
                provenance: ProvenanceClass::Remembered,
                base_confidence: base_conf,
                half_life_days: f64::from(*half_life_days),
                created_at_ns: *now_ns,
                inverted_antipattern: false,
                inversion_reason: None,
                digest,
            };
            // Enforce canonical FSS-171 MemoryRow invariants (secret exclusion, ID/text hygiene,
            // ProvenanceClass::Remembered, zero capability/policy authority) BEFORE persisting!
            if let Err(err) = note.to_canonical_memory_row("site:local-cli") {
                return (
                    object(&[
                        ("format", string("fss-operational-memory/v1")),
                        ("action", string("store")),
                        ("errorId", string(err.code())),
                        ("reason", string(&err.to_string())),
                    ]),
                    ExitIdentity::AGENT_REFUSED,
                );
            }
            if let Err(err) = append_memory_note(root, &note) {
                return (
                    object(&[
                        ("schema", string("fss.cli_diagnostic.v1")),
                        ("command", string("memory")),
                        ("reason", string(&err)),
                    ]),
                    ExitIdentity::RUNTIME_FAILURE,
                );
            }
            let out = object(&[
                ("format", string("fss-operational-memory/v1")),
                ("action", string("store")),
                ("memoryId", string(&note.memory_id)),
                ("provenance", string(note.provenance.as_str())),
                ("authoritative", "false".to_owned()),
                ("digest", string(&note.digest.to_text())),
            ]);
            (out, ExitIdentity::SUCCESS)
        }
        MemoryCommand::Query {
            root,
            subject,
            now_ns,
            ..
        } => {
            let notes = match load_memory_notes(root) {
                Ok(n) => n,
                Err(err) => {
                    return (
                        object(&[
                            ("schema", string("fss.cli_diagnostic.v1")),
                            ("command", string("memory")),
                            ("reason", string(&err)),
                        ]),
                        ExitIdentity::RUNTIME_FAILURE,
                    );
                }
            };
            let rows: Vec<String> = notes
                .iter()
                .filter(|n| subject.as_deref().is_none_or(|s| s == n.subject))
                .map(|n| {
                    let injection_tainted = n
                        .to_canonical_memory_row("site:local-cli")
                        .map(|r| !scan_memory_for_authority_injection(&[r]).is_empty())
                        .unwrap_or(true);
                    object(&[
                        ("memoryId", string(&n.memory_id)),
                        ("subject", string(&n.subject)),
                        ("claim", string(&n.claim)),
                        ("provenance", string(n.provenance.as_str())),
                        (
                            "decayedConfidence",
                            format!("{:.6}", n.decayed_confidence(*now_ns)),
                        ),
                        ("invertedAntipattern", n.inverted_antipattern.to_string()),
                        ("injectionTainted", injection_tainted.to_string()),
                        ("grantsEffectAuthority", "false".to_owned()),
                    ])
                })
                .collect();
            let out = object(&[
                ("format", string("fss-operational-memory/v1")),
                ("action", string("query")),
                ("authoritative", "false".to_owned()),
                ("notes", array(&rows)),
            ]);
            (out, ExitIdentity::SUCCESS)
        }
        MemoryCommand::Invert {
            root,
            memory_id,
            reason,
            ..
        } => {
            let notes = match load_memory_notes(root) {
                Ok(n) => n,
                Err(err) => {
                    return (
                        object(&[
                            ("schema", string("fss.cli_diagnostic.v1")),
                            ("command", string("memory")),
                            ("reason", string(&err)),
                        ]),
                        ExitIdentity::RUNTIME_FAILURE,
                    );
                }
            };
            let Some(mut target) = notes.into_iter().find(|n| n.memory_id == *memory_id) else {
                return (
                    object(&[
                        ("format", string("fss-operational-memory/v1")),
                        ("action", string("invert")),
                        ("errorId", string("ERR-MEMORY-NOT-FOUND-001")),
                    ]),
                    ExitIdentity::AGENT_REFUSED,
                );
            };
            target.inverted_antipattern = true;
            target.inversion_reason = Some(reason.clone());
            if let Err(err) = append_memory_note(root, &target) {
                return (
                    object(&[
                        ("schema", string("fss.cli_diagnostic.v1")),
                        ("command", string("memory")),
                        ("reason", string(&err)),
                    ]),
                    ExitIdentity::RUNTIME_FAILURE,
                );
            }
            let out = object(&[
                ("format", string("fss-operational-memory/v1")),
                ("action", string("invert")),
                ("memoryId", string(&target.memory_id)),
                ("invertedAntipattern", "true".to_owned()),
                ("auditHistoryPreserved", "true".to_owned()),
            ]);
            (out, ExitIdentity::SUCCESS)
        }
        MemoryCommand::Reconcile {
            root,
            subject,
            observed_claim,
            ..
        } => {
            let notes = match load_memory_notes(root) {
                Ok(n) => n,
                Err(err) => {
                    return (
                        object(&[
                            ("schema", string("fss.cli_diagnostic.v1")),
                            ("command", string("memory")),
                            ("reason", string(&err)),
                        ]),
                        ExitIdentity::RUNTIME_FAILURE,
                    );
                }
            };
            let verdicts: Vec<String> = notes
                .iter()
                .filter(|n| n.subject == *subject)
                .map(|n| {
                    let v = reconcile_memory_with_observed(n, observed_claim);
                    object(&[
                        ("memoryId", string(&n.memory_id)),
                        ("winningProvenance", string(v.winning_provenance.as_str())),
                        ("canonicalClaim", string(&v.canonical_claim)),
                        (
                            "contradictionDetected",
                            v.contradiction_detected.to_string(),
                        ),
                        (
                            "rememberedOverrodeObserved",
                            v.remembered_overrode_observed.to_string(),
                        ),
                        ("advisoryNote", string(&v.advisory_note)),
                    ])
                })
                .collect();
            let out = object(&[
                ("format", string("fss-operational-memory/v1")),
                ("action", string("reconcile")),
                (
                    "canonicalWinner",
                    string(ProvenanceClass::Observed.as_str()),
                ),
                ("canonicalClaim", string(observed_claim)),
                ("rememberedOverrodeObserved", "false".to_owned()),
                ("verdicts", array(&verdicts)),
            ]);
            (out, ExitIdentity::SUCCESS)
        }
    }
}
