#![forbid(unsafe_code)]
//! Deterministic pure-Rust `SLO-RECOVERY-001` checkpoint publication, bounded tail replay,
//! external blind recovery reader, and standalone `GATE-040` verifier (`RC-42` / `RC-T35`).
//!
//! Normative target (`registries/SLOS.md`):
//! - ID: `SLO-RECOVERY-001`
//! - Target: `"authority checkpoint published and verified within bounded replay tail and recovery time"`
//! - Measurement surface: `"clean anchor and declared delta backlog; excludes uncommitted transaction tail"`
//! - Owning gate: `GATE-040` (`fss-x4a.2.5`)
//! - Owning cost rows: `COST-CHECKPOINT-001`, `COST-LEDGER-REPLAY-001`
//!
//! # Scope and honest non-claims
//!
//! Drives real [`MerkleEpochLedger`] checkpoints and epoch segments, real [`DurableReferenceLedger`]
//! two-phase journals, real [`HighWaterProtocol`] derived-index validation, real
//! [`inspect_epochs_readonly`] lock-free verification, and an independent ordered
//! [`IndependentPrefixOracle`] across:
//! - absent/zero profile-bound refusals,
//! - corrupt authority root refusals (never false healthy, never inferred negative),
//! - backlog boundaries (`0`, `limit - 1`, `limit`, and over-budget `limit + 1` refusal),
//! - crashes before and after every publish fence (unrenamed `.fssc.tmp` checkpoint, torn
//!   `BodyWrite` tail after checkpoint, `CommitSync` boundary with committed tail, corrupt latest
//!   checkpoint quarantine + fallback to prior checkpoint),
//! - duplicate retry idempotency (`duplicate_attempt_count` tracked, zero hidden retries) and
//!   conflicting `BatchId` refusal (`ERR-LEDGER-DURABLE-BATCH-ID-CONFLICT-001`),
//! - revoked read-grant refusal before first serviceable authorized query,
//! - substituted newer derived-index rejection (`RebuildReason::CursorAheadOfHead`), and
//! - cold vs warm recovery read latency/byte separation.
//!
//! **No-Claim boundary:** Passing this local qualification certifies the pure-Rust checkpoint,
//! replay, prefix-oracle, and `GATE-040` verifier contracts under the declared local POSIX
//! storage profile. It does **not** certify cross-host physical power-loss hardware or remote
//! archival tiers, and [`verify_slo_recovery_001_gate_040`] refuses any manifest claiming global
//! `achieved` status from local software-fault trials.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom};
use std::path::Path;
use std::time::Instant;

use fss_core::{
    BatchId, CanonicalDecoder, CanonicalEncoder, CaptureInterval, ContentDigest, DigestAlgorithm,
    EvidenceDelta, EvidenceDeltaBatch, LedgerAnchor, ObjectId, Plane, TimestampNs, sha256,
};

use crate::slo_ingest_001::{format_digest_hex, sha256_prefixed_hex};
use fss_ledger::epochs::checkpoint_file_path;
use fss_ledger::{
    AppendPhase, CheckpointSummary, DerivedCacheKind, DerivedGenerationPin, DerivedHighWaterState,
    DurableLedgerError, DurableReferenceLedger, ERR_LEDGER_DURABLE_BATCH_ID_CONFLICT_001,
    EpochAppendReconciliation, EpochLedgerConfig, EpochLedgerError, HighWaterPlan,
    HighWaterProtocol, IncompleteTailPolicy, LedgerOracle, LedgerReplayCursor, MerkleEpochLedger,
    OracleLimits, RebuildReason, ReplayPageBudget, inspect_epochs_readonly, merkle_genesis_anchor,
    read_and_verify_checkpoint, successor_history_root_v2,
};

/// Registered SLO identity (`registries/SLOS.md`).
pub const SLO_RECOVERY_001_ID: &str = "SLO-RECOVERY-001";
/// Owning qualification gate (`registries/GATES.md`).
pub const SLO_RECOVERY_001_GATE_ID: &str = "GATE-040";
/// Owning checkpoint publication cost row (`architecture/operation_cost_registry.toml`).
pub const SLO_RECOVERY_001_CHECKPOINT_COST_ID: &str = "COST-CHECKPOINT-001";
/// Owning ledger replay cost row (`architecture/operation_cost_registry.toml`).
pub const SLO_RECOVERY_001_REPLAY_COST_ID: &str = "COST-LEDGER-REPLAY-001";
/// Tracking bead ID (`RC-42`).
pub const SLO_RECOVERY_001_BEAD_ID: &str = "fss-rc-bridge-epic-tzu2o.64";
/// Companion proof bead ID (`RC-T35`).
pub const SLO_RECOVERY_001_PROOF_BEAD_ID: &str = "fss-rc-bridge-epic-tzu2o.65";
/// Exact normative target string from `registries/SLOS.md`.
pub const SLO_RECOVERY_001_TARGET_STATEMENT: &str =
    "authority checkpoint published and verified within bounded replay tail and recovery time";
/// Exact measurement surface from `registries/SLOS.md`.
pub const SLO_RECOVERY_001_MEASUREMENT_SURFACE: &str =
    "clean anchor and declared delta backlog; excludes uncommitted transaction tail";

/// Internal framing magic for durable recovery receipts (`FSRC`).
pub const RECOVERY_RECEIPT_MAGIC: [u8; 4] = *b"FSRC";
/// Version 1 durable recovery receipt wire format.
pub const RECOVERY_RECEIPT_FORMAT_V1: u16 = 1;
/// Version 2 durable recovery receipt wire format (adds external reader + serviceable query proof).
pub const RECOVERY_RECEIPT_FORMAT_V2: u16 = 2;
/// Hard ceiling on one encoded durable recovery receipt (64 KiB).
pub const MAX_RECOVERY_RECEIPT_BYTES: usize = 65_536;
/// Hard ceiling on trials admitted in one recovery qualification manifest.
pub const MAX_RECOVERY_QUALIFICATION_TRIALS: usize = 128;
/// Default validity window (7 days in nanoseconds).
pub const DEFAULT_RECOVERY_VALIDITY_WINDOW_NS: u64 = 7 * 24 * 3_600 * 1_000_000_000;
/// Default declared replay-tail batch bound (`limit`) for the local reference profile.
pub const DEFAULT_DECLARED_BACKLOG_LIMIT: u64 = 16;
/// Default declared maximum recovery wall-time budget in milliseconds for the local reference profile.
pub const DEFAULT_MAX_RECOVERY_ELAPSED_MS: u64 = 5_000;

/// Required query read capability for authorized blind recovery queries.
pub const CAP_RECOVERY_QUERY: &str = "CAP-AGENT-QUERY-001";
/// Required situation read capability for authorized blind recovery orientation.
pub const CAP_RECOVERY_SITUATION_READ: &str = "CAP-AGENT-SITUATION-READ-001";

const INTERNAL_MANIFEST_DOMAIN: &str = "fss-internal-slo-recovery-001-manifest-v1";
const INTERNAL_VERDICT_DOMAIN: &str = "fss-internal-slo-recovery-001-verdict-v1";
const INTERNAL_RECEIPT_V1_TAG: &[u8] = b"fss-internal-recovery-receipt-v1";
const INTERNAL_RECEIPT_V2_TAG: &[u8] = b"fss-internal-recovery-receipt-v2";
const INTERNAL_QUERY_PROOF_TAG: &str = "fss-internal-recovery-first-query-v1";

struct HashBuf(Vec<u8>);

impl HashBuf {
    fn new(domain: &str) -> Self {
        let mut h = Self(Vec::with_capacity(256));
        h.push_str(domain);
        h
    }

    fn push_str(&mut self, s: &str) {
        self.0.extend_from_slice(&(s.len() as u64).to_be_bytes());
        self.0.extend_from_slice(s.as_bytes());
    }

    fn push_u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }

    fn push_f64(&mut self, v: f64) {
        let bits = if v == 0.0 {
            0.0_f64.to_bits()
        } else if v.is_nan() {
            f64::NAN.to_bits()
        } else {
            v.to_bits()
        };
        self.0.extend_from_slice(&bits.to_be_bytes());
    }

    fn push_bool(&mut self, b: bool) {
        self.0.push(u8::from(b));
    }

    fn push_digest(&mut self, d: ContentDigest) {
        self.0.extend_from_slice(&d.bytes());
    }

    fn finish(self) -> String {
        sha256_prefixed_hex(&self.0)
    }
}

/// Typed error returned by `SLO-RECOVERY-001` profile parsing, codec, or campaign execution.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RecoveryQualificationError {
    /// Registered profile or operation-cost row lacked a required positive bound.
    MissingOrInvalidProfileBound {
        /// Exact field or cost-row identifier that failed validation.
        field: &'static str,
    },
    /// Durable recovery receipt failed binary framing, checksum, version, or rollback rules.
    ReceiptCodec {
        /// Stable failure tag.
        reason: &'static str,
    },
    /// Lossless v2 -> v1 rollback refused because v2-only fields would be discarded.
    LossyRollbackRefused(&'static str),
    /// Underlying ledger or I/O failure during qualification execution.
    Execution(String),
}

impl fmt::Display for RecoveryQualificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingOrInvalidProfileBound { field } => {
                write!(
                    f,
                    "missing or invalid registered recovery profile bound: {field}"
                )
            }
            Self::ReceiptCodec { reason } => write!(f, "recovery receipt codec error: {reason}"),
            Self::LossyRollbackRefused(detail) => {
                write!(f, "lossless rollback to v1 refused: {detail}")
            }
            Self::Execution(detail) => {
                write!(f, "recovery qualification execution error: {detail}")
            }
        }
    }
}

impl Error for RecoveryQualificationError {}

/// Registered recovery profile bounds resolved from `architecture/operation_cost_registry.toml`
/// (`COST-CHECKPOINT-001` + `COST-LEDGER-REPLAY-001`) and declared backlog/time limits.
#[derive(Clone, Debug, PartialEq)]
pub struct RecoveryProfileBounds {
    /// `COST-CHECKPOINT-001` maximum checkpoint latency bound (ms).
    pub checkpoint_latency_ms: f64,
    /// `COST-CHECKPOINT-001` maximum checkpoint byte ceiling.
    pub checkpoint_max_bytes: u64,
    /// `COST-CHECKPOINT-001` maximum checkpoint storage operations.
    pub checkpoint_storage_ops: u64,
    /// `COST-LEDGER-REPLAY-001` maximum replay latency bound per unit (ms).
    pub replay_latency_ms_per_unit: f64,
    /// `COST-LEDGER-REPLAY-001` maximum replay byte budget.
    pub replay_max_bytes: u64,
    /// `COST-LEDGER-REPLAY-001` maximum replay storage operations.
    pub replay_storage_ops: u64,
    /// Declared maximum committed batches permitted in the post-checkpoint replay tail (`limit`).
    pub max_replay_tail_batches: u64,
    /// Declared maximum wall-clock milliseconds permitted from cold open to first verified query.
    pub max_recovery_elapsed_ms: u64,
}

impl RecoveryProfileBounds {
    /// Validates that every registered limit is present, finite, and strictly positive.
    pub fn validate(&self) -> Result<(), RecoveryQualificationError> {
        if !self.checkpoint_latency_ms.is_finite() || self.checkpoint_latency_ms <= 0.0 {
            return Err(RecoveryQualificationError::MissingOrInvalidProfileBound {
                field: "COST-CHECKPOINT-001.latency_ms",
            });
        }
        if self.checkpoint_max_bytes == 0 {
            return Err(RecoveryQualificationError::MissingOrInvalidProfileBound {
                field: "COST-CHECKPOINT-001.bytes",
            });
        }
        if self.checkpoint_storage_ops == 0 {
            return Err(RecoveryQualificationError::MissingOrInvalidProfileBound {
                field: "COST-CHECKPOINT-001.storage_operations",
            });
        }
        if !self.replay_latency_ms_per_unit.is_finite() || self.replay_latency_ms_per_unit <= 0.0 {
            return Err(RecoveryQualificationError::MissingOrInvalidProfileBound {
                field: "COST-LEDGER-REPLAY-001.latency_ms",
            });
        }
        if self.replay_max_bytes == 0 {
            return Err(RecoveryQualificationError::MissingOrInvalidProfileBound {
                field: "COST-LEDGER-REPLAY-001.bytes",
            });
        }
        if self.replay_storage_ops == 0 {
            return Err(RecoveryQualificationError::MissingOrInvalidProfileBound {
                field: "COST-LEDGER-REPLAY-001.storage_operations",
            });
        }
        if self.max_replay_tail_batches == 0 {
            return Err(RecoveryQualificationError::MissingOrInvalidProfileBound {
                field: "profile.max_replay_tail_batches",
            });
        }
        if self.max_recovery_elapsed_ms == 0 {
            return Err(RecoveryQualificationError::MissingOrInvalidProfileBound {
                field: "profile.max_recovery_elapsed_ms",
            });
        }
        Ok(())
    }

    /// Parses `COST-CHECKPOINT-001` and `COST-LEDGER-REPLAY-001` directly from the authoritative
    /// `architecture/operation_cost_registry.toml` text, failing closed if either cost row, its
    /// `SLO-RECOVERY-001` binding, or any required limit is missing or zero.
    pub fn from_registry_toml(
        toml_text: &str,
        max_replay_tail_batches: u64,
        max_recovery_elapsed_ms: u64,
    ) -> Result<Self, RecoveryQualificationError> {
        let cp = parse_cost_row_vector(
            toml_text,
            SLO_RECOVERY_001_CHECKPOINT_COST_ID,
            SLO_RECOVERY_001_ID,
        )?;
        let rp = parse_cost_row_vector(
            toml_text,
            SLO_RECOVERY_001_REPLAY_COST_ID,
            SLO_RECOVERY_001_ID,
        )?;
        let bounds = Self {
            checkpoint_latency_ms: cp.latency_ms,
            checkpoint_max_bytes: cp.bytes,
            checkpoint_storage_ops: cp.storage_operations,
            replay_latency_ms_per_unit: rp.latency_ms,
            replay_max_bytes: rp.bytes,
            replay_storage_ops: rp.storage_operations,
            max_replay_tail_batches,
            max_recovery_elapsed_ms,
        };
        bounds.validate()?;
        Ok(bounds)
    }

    /// Canonical digest binding every registered bound.
    #[must_use]
    pub fn bounds_digest(&self) -> String {
        let mut h = HashBuf::new("fss-internal-slo-recovery-001-bounds-v1");
        h.push_f64(self.checkpoint_latency_ms);
        h.push_u64(self.checkpoint_max_bytes);
        h.push_u64(self.checkpoint_storage_ops);
        h.push_f64(self.replay_latency_ms_per_unit);
        h.push_u64(self.replay_max_bytes);
        h.push_u64(self.replay_storage_ops);
        h.push_u64(self.max_replay_tail_batches);
        h.push_u64(self.max_recovery_elapsed_ms);
        h.finish()
    }
}

struct ParsedCostVector {
    latency_ms: f64,
    bytes: u64,
    storage_operations: u64,
}

fn parse_cost_row_vector(
    toml_text: &str,
    row_id: &'static str,
    required_slo: &str,
) -> Result<ParsedCostVector, RecoveryQualificationError> {
    let needle = format!("id = \"{row_id}\"");
    let mut blocks = toml_text.split("[[operation]]");
    let _ = blocks.next();
    let Some(block) = blocks.find(|b| b.contains(&needle)) else {
        return Err(RecoveryQualificationError::MissingOrInvalidProfileBound { field: row_id });
    };
    let slo_needle = format!("\"{required_slo}\"");
    if !block.contains(&slo_needle) {
        return Err(RecoveryQualificationError::MissingOrInvalidProfileBound { field: "slo_ids" });
    }
    let Some(vec_line) = block
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with("cost_vector"))
    else {
        return Err(RecoveryQualificationError::MissingOrInvalidProfileBound {
            field: "cost_vector",
        });
    };
    let latency_ms = extract_inline_f64(vec_line, "latency_ms").ok_or(
        RecoveryQualificationError::MissingOrInvalidProfileBound {
            field: "cost_vector.latency_ms",
        },
    )?;
    let bytes = extract_inline_u64(vec_line, "bytes").ok_or(
        RecoveryQualificationError::MissingOrInvalidProfileBound {
            field: "cost_vector.bytes",
        },
    )?;
    let storage_operations = extract_inline_u64(vec_line, "storage_operations").ok_or(
        RecoveryQualificationError::MissingOrInvalidProfileBound {
            field: "cost_vector.storage_operations",
        },
    )?;
    Ok(ParsedCostVector {
        latency_ms,
        bytes,
        storage_operations,
    })
}

fn extract_inline_value<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let idx = line.find(key)?;
    let rest = &line[idx + key.len()..];
    let after_eq = rest.trim_start().strip_prefix('=')?.trim_start();
    let end = after_eq.find([',', '}']).unwrap_or(after_eq.len());
    Some(after_eq[..end].trim())
}

fn extract_inline_f64(line: &str, key: &str) -> Option<f64> {
    extract_inline_value(line, key)?.parse::<f64>().ok()
}

fn extract_inline_u64(line: &str, key: &str) -> Option<u64> {
    extract_inline_value(line, key)?.parse::<u64>().ok()
}

/// Independent commit-fence witness recorded **before** every crash cut or boundary evaluation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommitFenceWitness {
    /// Highest committed batch ordinal before the cut.
    pub committed_ordinal: u64,
    /// Committed canonical state root before the cut.
    pub state_root: ContentDigest,
    /// Committed canonical v2 history root before the cut.
    pub history_root: ContentDigest,
    /// Digest of the last committed batch (or zero digest at genesis).
    pub last_batch_digest: ContentDigest,
    /// Highest verified checkpoint ordinal published before the cut (`0` if none yet).
    pub published_checkpoint_ordinal: u64,
    /// Count of committed retrievable child object roots before the cut.
    pub retrievable_children_count: u64,
    /// Count of committed pending effects before the cut.
    pub pending_effects_count: u64,
    /// Count of committed coverage witnesses before the cut.
    pub coverage_witnesses_count: u64,
}

/// One committed entry tracked by [`IndependentPrefixOracle`] independently of ledger checkpoints.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommittedPrefixEntry {
    /// 1-based commit ordinal.
    pub ordinal: u64,
    /// Committed batch identity.
    pub batch_id: BatchId,
    /// Committed batch canonical digest.
    pub batch_digest: ContentDigest,
    /// Resulting canonical state root.
    pub state_root: ContentDigest,
    /// Resulting canonical v2 history root.
    pub history_root: ContentDigest,
    /// Retrievable child roots named by this batch.
    pub children: Vec<ContentDigest>,
    /// Families mutated by this batch.
    pub families: BTreeSet<String>,
}

/// Independent ordered `EvidenceDeltaBatch` prefix accumulator completely decoupled from
/// [`MerkleEpochLedger`] checkpoints, caches, and derived indexes.
#[derive(Clone, Debug)]
pub struct IndependentPrefixOracle {
    site_lineage: String,
    genesis_anchor: LedgerAnchor,
    head_anchor: LedgerAnchor,
    history_root: ContentDigest,
    entries: Vec<CommittedPrefixEntry>,
    children: BTreeSet<ContentDigest>,
    pending_effects: BTreeSet<String>,
    coverage_witnesses: BTreeSet<String>,
    published_checkpoint_ordinal: u64,
}

impl IndependentPrefixOracle {
    /// Creates an empty prefix oracle anchored at genesis for `site_lineage`.
    pub fn new(site_lineage: &str) -> Result<Self, RecoveryQualificationError> {
        let genesis_anchor = merkle_genesis_anchor(site_lineage);
        let history_root = fss_ledger::genesis_history_root_v2(&genesis_anchor)
            .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
        Ok(Self {
            site_lineage: site_lineage.to_owned(),
            genesis_anchor: genesis_anchor.clone(),
            head_anchor: genesis_anchor,
            history_root,
            entries: Vec::new(),
            children: BTreeSet::new(),
            pending_effects: BTreeSet::new(),
            coverage_witnesses: BTreeSet::new(),
            published_checkpoint_ordinal: 0,
        })
    }

    /// Records one committed `EvidenceDeltaBatch` into the independent prefix accumulator,
    /// recomputing the v2 history chain independently from `batch.batch_digest`.
    pub fn record_committed_batch(
        &mut self,
        batch: &EvidenceDeltaBatch,
    ) -> Result<(), RecoveryQualificationError> {
        let expected_seq = self.head_anchor.commit_sequence.saturating_add(1);
        if batch.new_anchor.commit_sequence != expected_seq
            || batch.basis_anchor.commit_sequence != self.head_anchor.commit_sequence
            || batch.basis_anchor.state_root != self.head_anchor.state_root
        {
            return Err(RecoveryQualificationError::Execution(format!(
                "oracle prefix discontinuity at expected ordinal {expected_seq}"
            )));
        }
        let next_history = successor_history_root_v2(
            self.history_root,
            expected_seq,
            batch.batch_digest,
            &batch.new_anchor,
        )
        .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
        let mut families = BTreeSet::new();
        for d in &batch.deltas {
            families.insert(d.family.clone());
            if d.family == "coverage_witness" {
                self.coverage_witnesses
                    .insert(d.object_id.as_str().to_owned());
            } else if d.family == "effect_obligation" {
                self.pending_effects.insert(d.object_id.as_str().to_owned());
            }
        }
        for child in &batch.children {
            self.children.insert(*child);
        }
        self.head_anchor = batch.new_anchor.clone();
        self.history_root = next_history;
        self.entries.push(CommittedPrefixEntry {
            ordinal: expected_seq,
            batch_id: batch.batch_id.clone(),
            batch_digest: batch.batch_digest,
            state_root: batch.new_anchor.state_root,
            history_root: next_history,
            children: batch.children.clone(),
            families,
        });
        Ok(())
    }

    /// Records that a verified checkpoint at `ordinal` was durably published.
    pub fn record_published_checkpoint(&mut self, ordinal: u64) {
        self.published_checkpoint_ordinal = self.published_checkpoint_ordinal.max(ordinal);
    }

    /// Captures the exact independent [`CommitFenceWitness`] immediately before a crash cut.
    #[must_use]
    pub fn fence_witness(&self) -> CommitFenceWitness {
        CommitFenceWitness {
            committed_ordinal: self.head_anchor.commit_sequence,
            state_root: self.head_anchor.state_root,
            history_root: self.history_root,
            last_batch_digest: self
                .entries
                .last()
                .map_or_else(zero_digest, |e| e.batch_digest),
            published_checkpoint_ordinal: self.published_checkpoint_ordinal,
            retrievable_children_count: self.children.len() as u64,
            pending_effects_count: self.pending_effects.len() as u64,
            coverage_witnesses_count: self.coverage_witnesses.len() as u64,
        }
    }

    /// Site lineage owned by this prefix oracle.
    #[must_use]
    pub fn site_lineage(&self) -> &str {
        &self.site_lineage
    }

    /// Genesis anchor.
    #[must_use]
    pub const fn genesis_anchor(&self) -> &LedgerAnchor {
        &self.genesis_anchor
    }

    /// Committed head anchor.
    #[must_use]
    pub const fn head_anchor(&self) -> &LedgerAnchor {
        &self.head_anchor
    }

    /// Committed v2 history root.
    #[must_use]
    pub const fn history_root(&self) -> ContentDigest {
        self.history_root
    }

    /// All committed entries in ascending ordinal order.
    #[must_use]
    pub fn entries(&self) -> &[CommittedPrefixEntry] {
        &self.entries
    }

    /// Committed retrievable child roots.
    #[must_use]
    pub const fn retrievable_children(&self) -> &BTreeSet<ContentDigest> {
        &self.children
    }

    /// Committed pending effect object IDs.
    #[must_use]
    pub const fn pending_effects(&self) -> &BTreeSet<String> {
        &self.pending_effects
    }

    /// Committed coverage witness object IDs.
    #[must_use]
    pub const fn coverage_witnesses(&self) -> &BTreeSet<String> {
        &self.coverage_witnesses
    }

    /// Verifies that an independently inspected v2 ledger matches this oracle prefix bit-for-bit.
    pub fn verify_inspection(
        &self,
        inspected: &fss_ledger::EpochLedgerInspection,
    ) -> Result<(), RecoveryQualificationError> {
        if inspected.head_anchor.commit_sequence != self.head_anchor.commit_sequence {
            return Err(RecoveryQualificationError::Execution(format!(
                "oracle commit_sequence mismatch: expected {} observed {}",
                self.head_anchor.commit_sequence, inspected.head_anchor.commit_sequence
            )));
        }
        if inspected.head_anchor.state_root != self.head_anchor.state_root {
            return Err(RecoveryQualificationError::Execution(
                "oracle state_root mismatch".to_owned(),
            ));
        }
        if inspected.history_root != self.history_root {
            return Err(RecoveryQualificationError::Execution(
                "oracle history_root mismatch".to_owned(),
            ));
        }
        if inspected.batches.len() != self.entries.len() {
            return Err(RecoveryQualificationError::Execution(format!(
                "oracle batch count mismatch: expected {} observed {}",
                self.entries.len(),
                inspected.batches.len()
            )));
        }
        for (expected, actual) in self.entries.iter().zip(inspected.batches.iter()) {
            if expected.batch_id != actual.batch_id || expected.batch_digest != actual.batch_digest
            {
                return Err(RecoveryQualificationError::Execution(format!(
                    "oracle batch identity/digest mismatch at ordinal {}",
                    expected.ordinal
                )));
            }
        }
        Ok(())
    }
}

/// Explicit read-authorization grant presented by a blind recovery reader.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorizedRecoveryReadGrant {
    /// Principal identity presenting the grant.
    pub principal: String,
    /// Capabilities granted to this reader.
    pub capabilities: BTreeSet<String>,
    /// Optional expiry timestamp in UNIX nanoseconds.
    pub expires_at_ns: Option<u64>,
    /// Explicit revocation flag (checked before every recovery read).
    pub revoked: bool,
}

impl AuthorizedRecoveryReadGrant {
    /// Constructs a valid non-revoked recovery read grant holding both query and situation read caps.
    #[must_use]
    pub fn valid(principal: &str, expires_at_ns: Option<u64>) -> Self {
        Self {
            principal: principal.to_owned(),
            capabilities: BTreeSet::from([
                CAP_RECOVERY_QUERY.to_owned(),
                CAP_RECOVERY_SITUATION_READ.to_owned(),
            ]),
            expires_at_ns,
            revoked: false,
        }
    }

    /// Evaluates whether this grant authorizes a blind recovery read at `now_ns`.
    pub fn authorize(&self, now_ns: u64) -> Result<(), &'static str> {
        if self.principal.is_empty() {
            return Err("missing_principal");
        }
        if self.revoked {
            return Err("grant_revoked");
        }
        if let Some(exp) = self.expires_at_ns
            && now_ns >= exp
        {
            return Err("grant_expired");
        }
        if !self.capabilities.contains(CAP_RECOVERY_QUERY)
            || !self.capabilities.contains(CAP_RECOVERY_SITUATION_READ)
        {
            return Err("missing_read_capability");
        }
        Ok(())
    }
}

/// Disposition of a derived index evaluated against canonical recovered authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DerivedIndexDisposition {
    /// Derived index watermark matches authoritative anchor and generation pin.
    Aligned,
    /// Derived index lags behind authority and requires bounded incremental catch-up or rebuild.
    RebuildRequired,
    /// Substituted derived index claimed a newer commit ordinal or forked root — rejected fail-closed.
    NewerDerivedIndexRejected,
}

impl DerivedIndexDisposition {
    /// Stable canonical spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aligned => "aligned",
            Self::RebuildRequired => "rebuild_required",
            Self::NewerDerivedIndexRejected => "newer_derived_index_rejected",
        }
    }
}

/// Versioned durable recovery receipt (`FSRC` v1 / v2) recording exact checkpoint verification,
/// committed authority ordinal, excluded uncommitted tail, replayed bytes, cold vs warm costs,
/// and the exact point when the first authorized query became serviceable (`RC-42` / `RC-T35`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryReceiptRecord {
    /// Site lineage identifier.
    pub site_lineage: String,
    /// Last verified committed ordinal in canonical authority.
    pub committed_authority_ordinal: u64,
    /// Highest verified checkpoint ordinal loaded during recovery (`0` if replayed from genesis).
    pub checkpoint_verified_ordinal: u64,
    /// Number of batches replayed after the verified checkpoint (or genesis).
    pub replayed_tail_batches: u64,
    /// Total bytes replayed from epoch segments after the checkpoint.
    pub replayed_bytes: u64,
    /// Uncommitted/torn tail bytes excluded (and quarantined when truncated).
    pub excluded_uncommitted_tail_bytes: u64,
    /// Verified canonical authority state root at `committed_authority_ordinal`.
    pub authority_state_root: ContentDigest,
    /// Verified canonical v2 history root at `committed_authority_ordinal`.
    pub authority_history_root: ContentDigest,
    /// Number of verified retrievable child objects anchored by the recovered history.
    pub retrievable_children_verified: u64,
    /// Number of duplicate retry attempts detected (zero hidden retries).
    pub duplicate_attempt_count: u64,
    /// Cold first-query latency in microseconds.
    pub cold_first_query_us: u64,
    /// Warm repeat-query latency in microseconds.
    pub warm_query_us: u64,
    /// v2-only: exact ordinal at which the first authorized query became serviceable.
    pub first_serviceable_query_ordinal: Option<u64>,
    /// v2-only: canonical digest of the first serviceable authorized query answer.
    pub first_serviceable_query_digest: Option<ContentDigest>,
    /// v2-only: principal identity whose authorized grant admitted the first serviceable query.
    pub authorized_principal: Option<String>,
}

impl RecoveryReceiptRecord {
    /// Validates non-empty lineage and non-laboratory digests.
    pub fn validate(&self) -> Result<(), RecoveryQualificationError> {
        if self.site_lineage.is_empty() || self.site_lineage.len() > 256 {
            return Err(RecoveryQualificationError::ReceiptCodec {
                reason: "invalid_site_lineage",
            });
        }
        if self.authority_state_root.is_laboratory() || self.authority_history_root.is_laboratory()
        {
            return Err(RecoveryQualificationError::ReceiptCodec {
                reason: "laboratory_digest_forbidden",
            });
        }
        if self.checkpoint_verified_ordinal > self.committed_authority_ordinal {
            return Err(RecoveryQualificationError::ReceiptCodec {
                reason: "checkpoint_ahead_of_committed_authority",
            });
        }
        if let Some(d) = self.first_serviceable_query_digest
            && (d.is_laboratory() || d.bytes() == [0_u8; 32])
        {
            return Err(RecoveryQualificationError::ReceiptCodec {
                reason: "invalid_serviceable_query_digest",
            });
        }
        if let Some(p) = &self.authorized_principal
            && (p.is_empty() || p.len() > 128)
        {
            return Err(RecoveryQualificationError::ReceiptCodec {
                reason: "invalid_authorized_principal",
            });
        }
        Ok(())
    }

    /// Encodes this receipt in v2 framed binary format (`FSRC`, version `2`, trailing SHA-256).
    pub fn encode_v2_framed(&self) -> Result<Vec<u8>, RecoveryQualificationError> {
        self.validate()?;
        let mut enc = CanonicalEncoder::new();
        encode_v1_body(self, &mut enc);
        match self.first_serviceable_query_ordinal {
            Some(ord) => {
                enc.bool(true);
                enc.u64(ord);
            }
            None => enc.bool(false),
        }
        match self.first_serviceable_query_digest {
            Some(d) => {
                enc.bool(true);
                enc.digest(d);
            }
            None => enc.bool(false),
        }
        match &self.authorized_principal {
            Some(p) => {
                enc.bool(true);
                enc.text(p);
            }
            None => enc.bool(false),
        }
        let body = enc
            .finish_checked()
            .map_err(|_| RecoveryQualificationError::ReceiptCodec {
                reason: "encode_v2_failed",
            })?;
        frame_receipt(RECOVERY_RECEIPT_FORMAT_V2, INTERNAL_RECEIPT_V2_TAG, &body)
    }

    /// Strict lossless rollback to v1 wire format; refuses if any v2-only serviceable-query field
    /// is populated so rollback never silently drops authority/proof bindings.
    pub fn rollback_to_v1_checked(&self) -> Result<Vec<u8>, RecoveryQualificationError> {
        self.validate()?;
        if self.first_serviceable_query_ordinal.is_some()
            || self.first_serviceable_query_digest.is_some()
            || self.authorized_principal.is_some()
        {
            return Err(RecoveryQualificationError::LossyRollbackRefused(
                "v2 receipt carries first_serviceable_query/authorized_principal fields",
            ));
        }
        let mut enc = CanonicalEncoder::new();
        encode_v1_body(self, &mut enc);
        let body = enc
            .finish_checked()
            .map_err(|_| RecoveryQualificationError::ReceiptCodec {
                reason: "encode_v1_failed",
            })?;
        frame_receipt(RECOVERY_RECEIPT_FORMAT_V1, INTERNAL_RECEIPT_V1_TAG, &body)
    }

    /// Explicit-omission rollback to v1 wire format, returning `(v1_bytes, omitted_v2_fields)`.
    pub fn rollback_to_v1_with_omission_report(
        &self,
    ) -> Result<(Vec<u8>, usize), RecoveryQualificationError> {
        self.validate()?;
        let omitted = usize::from(self.first_serviceable_query_ordinal.is_some())
            + usize::from(self.first_serviceable_query_digest.is_some())
            + usize::from(self.authorized_principal.is_some());
        let mut downgraded = self.clone();
        downgraded.first_serviceable_query_ordinal = None;
        downgraded.first_serviceable_query_digest = None;
        downgraded.authorized_principal = None;
        let bytes = downgraded.rollback_to_v1_checked()?;
        Ok((bytes, omitted))
    }

    /// Decodes a v1 or v2 framed durable recovery receipt, transparently migrating v1 to v2
    /// while rejecting bad magic, unknown versions, truncation, trailing bytes, or checksum flips.
    pub fn decode_framed(bytes: &[u8]) -> Result<(u16, Self), RecoveryQualificationError> {
        if bytes.len() < 4 + 2 + 4 + 32 {
            return Err(RecoveryQualificationError::ReceiptCodec {
                reason: "truncated_header",
            });
        }
        if bytes.len() > MAX_RECOVERY_RECEIPT_BYTES {
            return Err(RecoveryQualificationError::ReceiptCodec {
                reason: "receipt_exceeds_max_bytes",
            });
        }
        if bytes[0..4] != RECOVERY_RECEIPT_MAGIC {
            return Err(RecoveryQualificationError::ReceiptCodec {
                reason: "bad_magic",
            });
        }
        let version = u16::from_be_bytes([bytes[4], bytes[5]]);
        let tag = match version {
            RECOVERY_RECEIPT_FORMAT_V1 => INTERNAL_RECEIPT_V1_TAG,
            RECOVERY_RECEIPT_FORMAT_V2 => INTERNAL_RECEIPT_V2_TAG,
            _ => {
                return Err(RecoveryQualificationError::ReceiptCodec {
                    reason: "unknown_version",
                });
            }
        };
        let body_len = u32::from_be_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as usize;
        let expected_total = 10_usize
            .checked_add(body_len)
            .and_then(|n| n.checked_add(32))
            .ok_or(RecoveryQualificationError::ReceiptCodec {
                reason: "length_overflow",
            })?;
        if bytes.len() < expected_total {
            return Err(RecoveryQualificationError::ReceiptCodec {
                reason: "truncated_body",
            });
        }
        if bytes.len() > expected_total {
            return Err(RecoveryQualificationError::ReceiptCodec {
                reason: "trailing_bytes",
            });
        }
        let body = &bytes[10..10 + body_len];
        let stored_hash = &bytes[10 + body_len..expected_total];
        let mut checksum_input = Vec::with_capacity(tag.len() + 10 + body.len());
        checksum_input.extend_from_slice(tag);
        checksum_input.extend_from_slice(&bytes[..10 + body_len]);
        let computed = sha256(&checksum_input);
        if stored_hash != computed.as_slice() {
            return Err(RecoveryQualificationError::ReceiptCodec {
                reason: "checksum_mismatch",
            });
        }
        let mut dec = CanonicalDecoder::new(body);
        let mut rec = decode_v1_body(&mut dec)?;
        if version == RECOVERY_RECEIPT_FORMAT_V2 {
            if dec
                .bool()
                .map_err(|_| RecoveryQualificationError::ReceiptCodec {
                    reason: "decode_v2_ordinal_flag",
                })?
            {
                rec.first_serviceable_query_ordinal =
                    Some(
                        dec.u64()
                            .map_err(|_| RecoveryQualificationError::ReceiptCodec {
                                reason: "decode_v2_ordinal",
                            })?,
                    );
            }
            if dec
                .bool()
                .map_err(|_| RecoveryQualificationError::ReceiptCodec {
                    reason: "decode_v2_digest_flag",
                })?
            {
                rec.first_serviceable_query_digest =
                    Some(
                        dec.digest()
                            .map_err(|_| RecoveryQualificationError::ReceiptCodec {
                                reason: "decode_v2_digest",
                            })?,
                    );
            }
            if dec
                .bool()
                .map_err(|_| RecoveryQualificationError::ReceiptCodec {
                    reason: "decode_v2_principal_flag",
                })?
            {
                rec.authorized_principal = Some(
                    dec.text()
                        .map_err(|_| RecoveryQualificationError::ReceiptCodec {
                            reason: "decode_v2_principal",
                        })?
                        .to_owned(),
                );
            }
        }
        dec.ensure_finished()
            .map_err(|_| RecoveryQualificationError::ReceiptCodec {
                reason: "trailing_canonical_bytes",
            })?;
        rec.validate()?;
        Ok((version, rec))
    }
}

fn encode_v1_body(rec: &RecoveryReceiptRecord, enc: &mut CanonicalEncoder) {
    enc.text(&rec.site_lineage);
    enc.u64(rec.committed_authority_ordinal);
    enc.u64(rec.checkpoint_verified_ordinal);
    enc.u64(rec.replayed_tail_batches);
    enc.u64(rec.replayed_bytes);
    enc.u64(rec.excluded_uncommitted_tail_bytes);
    enc.digest(rec.authority_state_root);
    enc.digest(rec.authority_history_root);
    enc.u64(rec.retrievable_children_verified);
    enc.u64(rec.duplicate_attempt_count);
    enc.u64(rec.cold_first_query_us);
    enc.u64(rec.warm_query_us);
}

fn decode_v1_body(
    dec: &mut CanonicalDecoder<'_>,
) -> Result<RecoveryReceiptRecord, RecoveryQualificationError> {
    let err = |reason: &'static str| RecoveryQualificationError::ReceiptCodec { reason };
    Ok(RecoveryReceiptRecord {
        site_lineage: dec.text().map_err(|_| err("site_lineage"))?.to_owned(),
        committed_authority_ordinal: dec.u64().map_err(|_| err("committed_ordinal"))?,
        checkpoint_verified_ordinal: dec.u64().map_err(|_| err("checkpoint_ordinal"))?,
        replayed_tail_batches: dec.u64().map_err(|_| err("replayed_tail_batches"))?,
        replayed_bytes: dec.u64().map_err(|_| err("replayed_bytes"))?,
        excluded_uncommitted_tail_bytes: dec.u64().map_err(|_| err("excluded_tail_bytes"))?,
        authority_state_root: dec.digest().map_err(|_| err("authority_state_root"))?,
        authority_history_root: dec.digest().map_err(|_| err("authority_history_root"))?,
        retrievable_children_verified: dec.u64().map_err(|_| err("retrievable_children"))?,
        duplicate_attempt_count: dec.u64().map_err(|_| err("duplicate_attempts"))?,
        cold_first_query_us: dec.u64().map_err(|_| err("cold_first_query_us"))?,
        warm_query_us: dec.u64().map_err(|_| err("warm_query_us"))?,
        first_serviceable_query_ordinal: None,
        first_serviceable_query_digest: None,
        authorized_principal: None,
    })
}

fn frame_receipt(
    version: u16,
    tag: &[u8],
    body: &[u8],
) -> Result<Vec<u8>, RecoveryQualificationError> {
    let body_len =
        u32::try_from(body.len()).map_err(|_| RecoveryQualificationError::ReceiptCodec {
            reason: "body_len_overflow",
        })?;
    let total = 10_usize
        .checked_add(body.len())
        .and_then(|n| n.checked_add(32))
        .ok_or(RecoveryQualificationError::ReceiptCodec {
            reason: "frame_len_overflow",
        })?;
    if total > MAX_RECOVERY_RECEIPT_BYTES {
        return Err(RecoveryQualificationError::ReceiptCodec {
            reason: "receipt_exceeds_max_bytes",
        });
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&RECOVERY_RECEIPT_MAGIC);
    out.extend_from_slice(&version.to_be_bytes());
    out.extend_from_slice(&body_len.to_be_bytes());
    out.extend_from_slice(body);
    let mut checksum_input = Vec::with_capacity(tag.len() + out.len());
    checksum_input.extend_from_slice(tag);
    checksum_input.extend_from_slice(&out);
    let digest = sha256(&checksum_input);
    out.extend_from_slice(&digest);
    Ok(out)
}

/// Complete closed set of `SLO-RECOVERY-001` qualification regimes (`RC-42` / `RC-T35`).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum RecoveryTrialRegime {
    /// Absent or zero profile/cost bounds MUST fail closed before any positive claim.
    MissingProfileBoundsRefused,
    /// Corrupt authority epoch header MUST fail closed (never false healthy / inferred negative).
    CorruptAuthorityHeaderRefused,
    /// Clean checkpoint right at tip (`0` tail backlog).
    BacklogZeroCleanCheckpoint,
    /// Declared backlog boundary at `limit - 1`.
    BacklogLimitMinusOne,
    /// Declared backlog boundary at exact `limit`.
    BacklogExactLimit,
    /// Over-budget backlog at `limit + 1` MUST fail closed.
    BacklogLimitPlusOneRefused,
    /// Crash before checkpoint atomic rename (orphaned `.fssc.tmp` excluded).
    CrashBeforeCheckpointRenameFence,
    /// Crash after checkpoint publish fence with torn `BodyWrite` uncommitted tail.
    CrashAfterCheckpointTornTail,
    /// Crash after checkpoint publish fence across `CommitSync` with committed tail batches.
    CrashAfterCheckpointCommittedTailSync,
    /// Corrupt latest checkpoint quarantined with verified fallback to prior checkpoint.
    CorruptLatestCheckpointFallback,
    /// Duplicate retry idempotency (`duplicate_attempt_count`) + conflicting payload refusal.
    DuplicateRetryAndConflictRefused,
    /// Revoked read grant refused before first serviceable authorized query.
    RevokedGrantRefusedThenAuthorizedRead,
    /// Substituted newer derived index ahead of canonical authority rejected fail-closed.
    NewerDerivedIndexSubstitutionRejected,
}

impl RecoveryTrialRegime {
    /// Stable canonical machine name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissingProfileBoundsRefused => "missing_profile_bounds_refused",
            Self::CorruptAuthorityHeaderRefused => "corrupt_authority_header_refused",
            Self::BacklogZeroCleanCheckpoint => "backlog_zero_clean_checkpoint",
            Self::BacklogLimitMinusOne => "backlog_limit_minus_one",
            Self::BacklogExactLimit => "backlog_exact_limit",
            Self::BacklogLimitPlusOneRefused => "backlog_limit_plus_one_refused",
            Self::CrashBeforeCheckpointRenameFence => "crash_before_checkpoint_rename_fence",
            Self::CrashAfterCheckpointTornTail => "crash_after_checkpoint_torn_tail",
            Self::CrashAfterCheckpointCommittedTailSync => {
                "crash_after_checkpoint_committed_tail_sync"
            }
            Self::CorruptLatestCheckpointFallback => "corrupt_latest_checkpoint_fallback",
            Self::DuplicateRetryAndConflictRefused => "duplicate_retry_and_conflict_refused",
            Self::RevokedGrantRefusedThenAuthorizedRead => {
                "revoked_grant_refused_then_authorized_read"
            }
            Self::NewerDerivedIndexSubstitutionRejected => {
                "newer_derived_index_substitution_rejected"
            }
        }
    }

    /// Returns `true` when this regime is expected to terminate in a fail-closed refusal.
    #[must_use]
    pub const fn expects_refusal(self) -> bool {
        matches!(
            self,
            Self::MissingProfileBoundsRefused
                | Self::CorruptAuthorityHeaderRefused
                | Self::BacklogLimitPlusOneRefused
        )
    }
}

/// All 13 regimes required for a complete local `SLO-RECOVERY-001` qualification campaign.
pub const REQUIRED_RECOVERY_REGIMES: &[RecoveryTrialRegime] = &[
    RecoveryTrialRegime::MissingProfileBoundsRefused,
    RecoveryTrialRegime::CorruptAuthorityHeaderRefused,
    RecoveryTrialRegime::BacklogZeroCleanCheckpoint,
    RecoveryTrialRegime::BacklogLimitMinusOne,
    RecoveryTrialRegime::BacklogExactLimit,
    RecoveryTrialRegime::BacklogLimitPlusOneRefused,
    RecoveryTrialRegime::CrashBeforeCheckpointRenameFence,
    RecoveryTrialRegime::CrashAfterCheckpointTornTail,
    RecoveryTrialRegime::CrashAfterCheckpointCommittedTailSync,
    RecoveryTrialRegime::CorruptLatestCheckpointFallback,
    RecoveryTrialRegime::DuplicateRetryAndConflictRefused,
    RecoveryTrialRegime::RevokedGrantRefusedThenAuthorizedRead,
    RecoveryTrialRegime::NewerDerivedIndexSubstitutionRejected,
];

/// Disposition recorded for each trial in a `SLO-RECOVERY-001` campaign.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryTrialDisposition {
    /// Recovery matched the independent prefix oracle within every registered bound and served
    /// the first authorized query cleanly.
    RecoveredVerifiedWithinBudget,
    /// Fail-closed refusal triggered cleanly (missing bounds, corrupt authority, over-budget backlog).
    RefusedFailClosed,
    /// Unacceptable divergence, false-healthy recovery, or budget breach.
    FailedContractViolation,
}

impl RecoveryTrialDisposition {
    /// Stable canonical spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RecoveredVerifiedWithinBudget => "recovered_verified_within_budget",
            Self::RefusedFailClosed => "refused_fail_closed",
            Self::FailedContractViolation => "failed_contract_violation",
        }
    }
}

/// Public claim scope for `SLO-RECOVERY-001` manifests (prevents local-to-global overclaim).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SloRecovery001PublicStatus {
    /// Qualified strictly under the declared local POSIX checkpoint/replay profile.
    QualifiedScopedLocalProfile,
    /// Refused by `GATE-040` verifier.
    Rejected,
    /// Forbidden overclaim (e.g. claiming global/cross-host `achieved` from local software trials).
    GlobalAchievedOverclaim,
}

impl SloRecovery001PublicStatus {
    /// Stable wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QualifiedScopedLocalProfile => "qualified_scoped_local_profile",
            Self::Rejected => "rejected",
            Self::GlobalAchievedOverclaim => "achieved",
        }
    }
}

/// Complete deterministic provenance and profile specification for one `SLO-RECOVERY-001` campaign.
#[derive(Clone, Debug, PartialEq)]
pub struct SloRecovery001FixtureSpec {
    /// Deterministic campaign seed.
    pub seed: u64,
    /// Issuance timestamp in UNIX nanoseconds.
    pub issued_at_ns: u64,
    /// Validity duration in nanoseconds.
    pub validity_window_ns: u64,
    /// Registered profile & cost bounds resolved from `architecture/operation_cost_registry.toml`.
    pub bounds: RecoveryProfileBounds,
    /// SHA-256 of `crates/fss-qual-sim/src/slo_recovery_001.rs`.
    pub source_digest: String,
    /// SHA-256 of `rust-toolchain.toml`.
    pub toolchain_digest: String,
    /// SHA-256 of `Cargo.lock`.
    pub cargo_lock_digest: String,
    /// SHA-256 of `registries/SLOS.md`.
    pub slos_registry_digest: String,
    /// SHA-256 of `architecture/operation_cost_registry.toml`.
    pub cost_registry_digest: String,
    /// Declared host/storage profile scope label.
    pub host_profile: String,
}

impl SloRecovery001FixtureSpec {
    /// Constructs the reference local-profile fixture spec from live registry files.
    pub fn from_registry_files(
        issued_at_ns: u64,
        cost_registry_toml: &str,
        source_digest: String,
        toolchain_digest: String,
        cargo_lock_digest: String,
        slos_registry_digest: String,
        cost_registry_digest: String,
    ) -> Result<Self, RecoveryQualificationError> {
        let bounds = RecoveryProfileBounds::from_registry_toml(
            cost_registry_toml,
            DEFAULT_DECLARED_BACKLOG_LIMIT,
            DEFAULT_MAX_RECOVERY_ELAPSED_MS,
        )?;
        Ok(Self {
            seed: 35_035,
            issued_at_ns,
            validity_window_ns: DEFAULT_RECOVERY_VALIDITY_WINDOW_NS,
            bounds,
            source_digest,
            toolchain_digest,
            cargo_lock_digest,
            slos_registry_digest,
            cost_registry_digest,
            host_profile: "local-posix-checkpoint-recovery-v2".to_owned(),
        })
    }

    /// Canonical digest over every immutable input and registered profile bound.
    #[must_use]
    pub fn fixture_digest(&self) -> String {
        let mut h = HashBuf::new("fss-internal-slo-recovery-001-fixture-v1");
        h.push_u64(self.seed);
        h.push_u64(self.issued_at_ns);
        h.push_u64(self.validity_window_ns);
        h.push_str(&self.bounds.bounds_digest());
        h.push_str(&self.source_digest);
        h.push_str(&self.toolchain_digest);
        h.push_str(&self.cargo_lock_digest);
        h.push_str(&self.slos_registry_digest);
        h.push_str(&self.cost_registry_digest);
        h.push_str(&self.host_profile);
        h.finish()
    }
}

/// Complete evidence row for one recovery qualification trial.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryTrialRecord {
    /// Stable trial identifier.
    pub trial_id: String,
    /// Regime exercised.
    pub regime: RecoveryTrialRegime,
    /// Independent commit-fence witness recorded before the crash cut or boundary check.
    pub pre_cut_fence: CommitFenceWitness,
    /// Highest verified committed ordinal after recovery.
    pub verified_ordinal: u64,
    /// Highest verified checkpoint ordinal loaded (`0` if genesis replay or refused).
    pub loaded_checkpoint_ordinal: u64,
    /// Number of corrupt checkpoints quarantined during fallback.
    pub quarantined_checkpoints: u64,
    /// Number of batches replayed from epoch segments after checkpoint.
    pub replayed_tail_batches: u64,
    /// Bytes replayed from epoch segments after checkpoint.
    pub replayed_bytes: u64,
    /// Uncommitted/torn tail bytes excluded.
    pub excluded_uncommitted_tail_bytes: u64,
    /// Duplicate retry attempts counted (zero hidden retries).
    pub duplicate_attempt_count: u64,
    /// Retrievable children verified against the independent prefix oracle.
    pub retrievable_children_verified: u64,
    /// Whether the recovered authority anchor + history root matched `IndependentPrefixOracle`.
    pub oracle_matched: bool,
    /// Disposition of derived-index evaluation.
    pub derived_index_disposition: DerivedIndexDisposition,
    /// Exact ordinal at which the first authorized query became serviceable (when served).
    pub first_serviceable_query_ordinal: Option<u64>,
    /// Canonical digest of the first authorized serviceable query answer (when served).
    pub first_serviceable_query_digest: Option<ContentDigest>,
    /// Cold first-query latency in microseconds (observed host telemetry; excluded from structural digest).
    pub cold_first_query_us: u64,
    /// Warm repeat-query latency in microseconds (observed host telemetry; excluded from structural digest).
    pub warm_query_us: u64,
    /// Cold bytes read during first recovery read.
    pub cold_bytes_read: u64,
    /// Warm bytes read during repeat recovery read.
    pub warm_bytes_read: u64,
    /// Elapsed wall-clock milliseconds for recovery + first serviceable query.
    pub recovery_elapsed_ms: u64,
    /// Final classified disposition.
    pub disposition: RecoveryTrialDisposition,
    /// Stable refusal or completion detail tag.
    pub detail_tag: String,
}

impl RecoveryTrialRecord {
    /// Deterministic structural digest excluding wall-clock microsecond jitter so identical runs
    /// remain bit-identically comparable while preserving every committed ordinal, root, byte count,
    /// fence witness, duplicate count, and disposition.
    #[must_use]
    pub fn structural_digest(&self) -> String {
        let mut h = HashBuf::new("fss-internal-slo-recovery-001-trial-v1");
        h.push_str(&self.trial_id);
        h.push_str(self.regime.as_str());
        h.push_u64(self.pre_cut_fence.committed_ordinal);
        h.push_digest(self.pre_cut_fence.state_root);
        h.push_digest(self.pre_cut_fence.history_root);
        h.push_digest(self.pre_cut_fence.last_batch_digest);
        h.push_u64(self.pre_cut_fence.published_checkpoint_ordinal);
        h.push_u64(self.pre_cut_fence.retrievable_children_count);
        h.push_u64(self.pre_cut_fence.pending_effects_count);
        h.push_u64(self.pre_cut_fence.coverage_witnesses_count);
        h.push_u64(self.verified_ordinal);
        h.push_u64(self.loaded_checkpoint_ordinal);
        h.push_u64(self.quarantined_checkpoints);
        h.push_u64(self.replayed_tail_batches);
        h.push_u64(self.replayed_bytes);
        h.push_u64(self.excluded_uncommitted_tail_bytes);
        h.push_u64(self.duplicate_attempt_count);
        h.push_u64(self.retrievable_children_verified);
        h.push_bool(self.oracle_matched);
        h.push_str(self.derived_index_disposition.as_str());
        h.push_bool(self.first_serviceable_query_ordinal.is_some());
        if let Some(o) = self.first_serviceable_query_ordinal {
            h.push_u64(o);
        }
        h.push_bool(self.first_serviceable_query_digest.is_some());
        if let Some(d) = self.first_serviceable_query_digest {
            h.push_digest(d);
        }
        h.push_u64(self.cold_bytes_read);
        h.push_u64(self.warm_bytes_read);
        h.push_str(self.disposition.as_str());
        h.push_str(&self.detail_tag);
        h.finish()
    }
}

/// Aggregated statistics across all trials of one `SLO-RECOVERY-001` campaign.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SloRecovery001Statistics {
    /// Total trials executed.
    pub total_trials: u64,
    /// Positive recovery trials verified against independent prefix oracle within bounds.
    pub verified_recovery_trials: u64,
    /// Fail-closed refusal trials cleanly rejected.
    pub refused_fail_closed_trials: u64,
    /// Contract violation count (must be `0`).
    pub violation_count: u64,
    /// Maximum replayed tail batches across passing positive trials.
    pub max_passing_tail_batches: u64,
    /// Maximum replayed bytes across passing positive trials.
    pub max_passing_replayed_bytes: u64,
    /// Total uncommitted tail bytes cleanly excluded across crash trials.
    pub total_excluded_uncommitted_tail_bytes: u64,
    /// Total duplicate retry attempts detected without duplicate commits.
    pub total_duplicate_attempts: u64,
    /// Distinct regimes covered.
    pub covered_regimes: BTreeSet<RecoveryTrialRegime>,
}

impl SloRecovery001Statistics {
    /// Computes canonical statistics over `trials`.
    #[must_use]
    pub fn compute(trials: &[RecoveryTrialRecord]) -> Self {
        let mut verified_recovery_trials = 0_u64;
        let mut refused_fail_closed_trials = 0_u64;
        let mut violation_count = 0_u64;
        let mut max_passing_tail_batches = 0_u64;
        let mut max_passing_replayed_bytes = 0_u64;
        let mut total_excluded_uncommitted_tail_bytes = 0_u64;
        let mut total_duplicate_attempts = 0_u64;
        let mut covered_regimes = BTreeSet::new();

        for t in trials {
            covered_regimes.insert(t.regime);
            total_excluded_uncommitted_tail_bytes = total_excluded_uncommitted_tail_bytes
                .saturating_add(t.excluded_uncommitted_tail_bytes);
            total_duplicate_attempts =
                total_duplicate_attempts.saturating_add(t.duplicate_attempt_count);
            match t.disposition {
                RecoveryTrialDisposition::RecoveredVerifiedWithinBudget => {
                    verified_recovery_trials += 1;
                    max_passing_tail_batches =
                        max_passing_tail_batches.max(t.replayed_tail_batches);
                    max_passing_replayed_bytes = max_passing_replayed_bytes.max(t.replayed_bytes);
                }
                RecoveryTrialDisposition::RefusedFailClosed => {
                    refused_fail_closed_trials += 1;
                }
                RecoveryTrialDisposition::FailedContractViolation => {
                    violation_count += 1;
                }
            }
        }

        Self {
            total_trials: trials.len() as u64,
            verified_recovery_trials,
            refused_fail_closed_trials,
            violation_count,
            max_passing_tail_batches,
            max_passing_replayed_bytes,
            total_excluded_uncommitted_tail_bytes,
            total_duplicate_attempts,
            covered_regimes,
        }
    }

    /// Canonical digest over aggregated statistics.
    #[must_use]
    pub fn statistics_digest(&self) -> String {
        let mut h = HashBuf::new("fss-internal-slo-recovery-001-stats-v1");
        h.push_u64(self.total_trials);
        h.push_u64(self.verified_recovery_trials);
        h.push_u64(self.refused_fail_closed_trials);
        h.push_u64(self.violation_count);
        h.push_u64(self.max_passing_tail_batches);
        h.push_u64(self.max_passing_replayed_bytes);
        h.push_u64(self.total_excluded_uncommitted_tail_bytes);
        h.push_u64(self.total_duplicate_attempts);
        h.push_u64(self.covered_regimes.len() as u64);
        for r in &self.covered_regimes {
            h.push_str(r.as_str());
        }
        h.finish()
    }
}

/// Complete sealed `SLO-RECOVERY-001` qualification manifest verified by [`verify_slo_recovery_001_gate_040`].
#[derive(Clone, Debug, PartialEq)]
pub struct SloRecovery001QualificationManifest {
    /// Registered SLO identity (`SLO-RECOVERY-001`).
    pub slo_id: String,
    /// Owning gate identity (`GATE-040`).
    pub gate_id: String,
    /// Public status claim (strictly scoped local profile).
    pub claimed_status: SloRecovery001PublicStatus,
    /// Fixture & registered profile specification.
    pub fixture: SloRecovery001FixtureSpec,
    /// Sealed fixture digest.
    pub fixture_digest: String,
    /// Ordered trial records.
    pub trials: Vec<RecoveryTrialRecord>,
    /// Sealed structural digest over all trial records.
    pub trials_digest: String,
    /// Aggregated statistics.
    pub statistics: SloRecovery001Statistics,
    /// Sealed statistics digest.
    pub statistics_digest: String,
    /// Whole-manifest sealed digest.
    pub manifest_digest: String,
}

impl SloRecovery001QualificationManifest {
    /// Computes canonical structural digest across ordered `trials`.
    #[must_use]
    pub fn compute_trials_digest(trials: &[RecoveryTrialRecord]) -> String {
        let mut h = HashBuf::new("fss-internal-slo-recovery-001-trials-v1");
        h.push_u64(trials.len() as u64);
        for t in trials {
            h.push_str(&t.structural_digest());
        }
        h.finish()
    }

    /// Computes canonical whole-manifest digest.
    #[must_use]
    pub fn compute_manifest_digest(
        slo_id: &str,
        gate_id: &str,
        claimed_status: SloRecovery001PublicStatus,
        fixture_digest: &str,
        trials_digest: &str,
        statistics_digest: &str,
    ) -> String {
        let mut h = HashBuf::new(INTERNAL_MANIFEST_DOMAIN);
        h.push_str(slo_id);
        h.push_str(gate_id);
        h.push_str(claimed_status.as_str());
        h.push_str(fixture_digest);
        h.push_str(trials_digest);
        h.push_str(statistics_digest);
        h.finish()
    }
}

/// Expected immutable provenance scope enforced by [`verify_slo_recovery_001_gate_040`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Gate040RecoveryExpectedScope {
    /// Expected SHA-256 of `slo_recovery_001.rs`.
    pub source_digest: String,
    /// Expected SHA-256 of `rust-toolchain.toml`.
    pub toolchain_digest: String,
    /// Expected SHA-256 of `Cargo.lock`.
    pub cargo_lock_digest: String,
    /// Expected SHA-256 of `registries/SLOS.md`.
    pub slos_registry_digest: String,
    /// Expected SHA-256 of `architecture/operation_cost_registry.toml`.
    pub cost_registry_digest: String,
    /// Expected host profile label.
    pub host_profile: String,
}

impl Gate040RecoveryExpectedScope {
    /// Derives expected verification scope from a live [`SloRecovery001FixtureSpec`].
    #[must_use]
    pub fn from_fixture(spec: &SloRecovery001FixtureSpec) -> Self {
        Self {
            source_digest: spec.source_digest.clone(),
            toolchain_digest: spec.toolchain_digest.clone(),
            cargo_lock_digest: spec.cargo_lock_digest.clone(),
            slos_registry_digest: spec.slos_registry_digest.clone(),
            cost_registry_digest: spec.cost_registry_digest.clone(),
            host_profile: spec.host_profile.clone(),
        }
    }
}

/// Fail-closed rejection classes produced by [`verify_slo_recovery_001_gate_040`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Gate040RecoveryRejection {
    /// Wrong SLO or gate identity.
    IdentityMismatch,
    /// Global `achieved` overclaim from local software-fault trials.
    GlobalOverclaimForbidden,
    /// Missing, zero, or non-finite registered profile/cost bounds.
    MissingOrInvalidProfileBounds(&'static str),
    /// Provenance digest mismatch (stale source, toolchain, lock, or registry drift).
    ProvenanceDrift(&'static str),
    /// Receipt expired or issued in the future relative to `verify_now_ns`.
    StaleOrExpiredManifest,
    /// Recomputed fixture, trials, statistics, or manifest digest did not match (fabricated/tampered receipt).
    FabricatedOrTamperedDigest(&'static str),
    /// Trial count empty or exceeds `MAX_RECOVERY_QUALIFICATION_TRIALS`.
    InvalidTrialCount,
    /// Required crash-fence, boundary, or adversarial regime missing.
    MissingRequiredRegime(RecoveryTrialRegime),
    /// One or more trials reported a contract violation or wrong disposition for its regime.
    TrialDispositionMismatch {
        /// Trial ID that failed verification.
        trial_id: String,
    },
    /// Passing positive trial exceeded registered replay tail, replay byte, or wall-time bounds.
    BudgetExceeded {
        /// Trial ID exceeding budget.
        trial_id: String,
    },
    /// Positive recovery trial lacked independent prefix oracle match or serviceable query proof.
    MissingOracleOrServiceableQueryProof {
        /// Trial ID lacking proof.
        trial_id: String,
    },
    /// Substituted newer derived index was not rejected fail-closed.
    NewerDerivedIndexNotRejected,
}

/// Standalone `GATE-040` verifier verdict for `SLO-RECOVERY-001`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Gate040RecoveryVerdict {
    /// Public status after verification.
    pub status: SloRecovery001PublicStatus,
    /// Ordered fail-closed rejections (empty iff qualified).
    pub rejections: Vec<Gate040RecoveryRejection>,
    /// Sealed verdict digest.
    pub verdict_digest: String,
}

impl Gate040RecoveryVerdict {
    /// Returns `true` iff zero rejections were emitted and status is `QualifiedScopedLocalProfile`.
    #[must_use]
    pub fn is_qualified(&self) -> bool {
        self.rejections.is_empty()
            && self.status == SloRecovery001PublicStatus::QualifiedScopedLocalProfile
    }
}

/// Independently verifies a [`SloRecovery001QualificationManifest`] against registered scope,
/// cryptographic digests, freshness, registered cost bounds, required crash-fence/boundary regimes,
/// and independent prefix oracle proofs (`GATE-040`).
#[must_use]
pub fn verify_slo_recovery_001_gate_040(
    manifest: &SloRecovery001QualificationManifest,
    expected: &Gate040RecoveryExpectedScope,
    verify_now_ns: u64,
) -> Gate040RecoveryVerdict {
    let mut rejections = Vec::new();

    if manifest.slo_id != SLO_RECOVERY_001_ID || manifest.gate_id != SLO_RECOVERY_001_GATE_ID {
        rejections.push(Gate040RecoveryRejection::IdentityMismatch);
    }
    if manifest.claimed_status != SloRecovery001PublicStatus::QualifiedScopedLocalProfile {
        rejections.push(Gate040RecoveryRejection::GlobalOverclaimForbidden);
    }
    if let Err(RecoveryQualificationError::MissingOrInvalidProfileBound { field }) =
        manifest.fixture.bounds.validate()
    {
        rejections.push(Gate040RecoveryRejection::MissingOrInvalidProfileBounds(
            field,
        ));
    }

    if manifest.fixture.source_digest != expected.source_digest {
        rejections.push(Gate040RecoveryRejection::ProvenanceDrift("source_digest"));
    }
    if manifest.fixture.toolchain_digest != expected.toolchain_digest {
        rejections.push(Gate040RecoveryRejection::ProvenanceDrift(
            "toolchain_digest",
        ));
    }
    if manifest.fixture.cargo_lock_digest != expected.cargo_lock_digest {
        rejections.push(Gate040RecoveryRejection::ProvenanceDrift(
            "cargo_lock_digest",
        ));
    }
    if manifest.fixture.slos_registry_digest != expected.slos_registry_digest {
        rejections.push(Gate040RecoveryRejection::ProvenanceDrift(
            "slos_registry_digest",
        ));
    }
    if manifest.fixture.cost_registry_digest != expected.cost_registry_digest {
        rejections.push(Gate040RecoveryRejection::ProvenanceDrift(
            "cost_registry_digest",
        ));
    }
    if manifest.fixture.host_profile != expected.host_profile {
        rejections.push(Gate040RecoveryRejection::ProvenanceDrift("host_profile"));
    }

    let expires_at = manifest
        .fixture
        .issued_at_ns
        .saturating_add(manifest.fixture.validity_window_ns);
    if manifest.fixture.validity_window_ns == 0
        || verify_now_ns < manifest.fixture.issued_at_ns
        || verify_now_ns > expires_at
    {
        rejections.push(Gate040RecoveryRejection::StaleOrExpiredManifest);
    }

    if manifest.trials.is_empty() || manifest.trials.len() > MAX_RECOVERY_QUALIFICATION_TRIALS {
        rejections.push(Gate040RecoveryRejection::InvalidTrialCount);
    }

    let recomputed_fixture = manifest.fixture.fixture_digest();
    if manifest.fixture_digest != recomputed_fixture {
        rejections.push(Gate040RecoveryRejection::FabricatedOrTamperedDigest(
            "fixture_digest",
        ));
    }
    let recomputed_trials =
        SloRecovery001QualificationManifest::compute_trials_digest(&manifest.trials);
    if manifest.trials_digest != recomputed_trials {
        rejections.push(Gate040RecoveryRejection::FabricatedOrTamperedDigest(
            "trials_digest",
        ));
    }
    let recomputed_stats = SloRecovery001Statistics::compute(&manifest.trials);
    if manifest.statistics != recomputed_stats
        || manifest.statistics_digest != recomputed_stats.statistics_digest()
    {
        rejections.push(Gate040RecoveryRejection::FabricatedOrTamperedDigest(
            "statistics_digest",
        ));
    }
    let recomputed_manifest = SloRecovery001QualificationManifest::compute_manifest_digest(
        &manifest.slo_id,
        &manifest.gate_id,
        manifest.claimed_status,
        &manifest.fixture_digest,
        &manifest.trials_digest,
        &manifest.statistics_digest,
    );
    if manifest.manifest_digest != recomputed_manifest {
        rejections.push(Gate040RecoveryRejection::FabricatedOrTamperedDigest(
            "manifest_digest",
        ));
    }

    for &regime in REQUIRED_RECOVERY_REGIMES {
        if !recomputed_stats.covered_regimes.contains(&regime) {
            rejections.push(Gate040RecoveryRejection::MissingRequiredRegime(regime));
        }
    }

    let bounds = &manifest.fixture.bounds;
    for trial in &manifest.trials {
        if trial.regime.expects_refusal() {
            if trial.disposition != RecoveryTrialDisposition::RefusedFailClosed {
                rejections.push(Gate040RecoveryRejection::TrialDispositionMismatch {
                    trial_id: trial.trial_id.clone(),
                });
            }
            continue;
        }
        if trial.disposition != RecoveryTrialDisposition::RecoveredVerifiedWithinBudget {
            rejections.push(Gate040RecoveryRejection::TrialDispositionMismatch {
                trial_id: trial.trial_id.clone(),
            });
            continue;
        }
        if !trial.oracle_matched
            || trial.first_serviceable_query_ordinal != Some(trial.verified_ordinal)
            || trial.first_serviceable_query_digest.is_none()
        {
            rejections.push(
                Gate040RecoveryRejection::MissingOracleOrServiceableQueryProof {
                    trial_id: trial.trial_id.clone(),
                },
            );
        }
        if trial.replayed_tail_batches > bounds.max_replay_tail_batches
            || trial.replayed_bytes > bounds.replay_max_bytes
            || trial.recovery_elapsed_ms > bounds.max_recovery_elapsed_ms
        {
            rejections.push(Gate040RecoveryRejection::BudgetExceeded {
                trial_id: trial.trial_id.clone(),
            });
        }
        if trial.regime == RecoveryTrialRegime::NewerDerivedIndexSubstitutionRejected
            && trial.derived_index_disposition != DerivedIndexDisposition::NewerDerivedIndexRejected
        {
            rejections.push(Gate040RecoveryRejection::NewerDerivedIndexNotRejected);
        }
    }

    let status = if rejections.is_empty() {
        SloRecovery001PublicStatus::QualifiedScopedLocalProfile
    } else {
        SloRecovery001PublicStatus::Rejected
    };
    let mut h = HashBuf::new(INTERNAL_VERDICT_DOMAIN);
    h.push_str(status.as_str());
    h.push_str(&manifest.manifest_digest);
    h.push_u64(verify_now_ns);
    h.push_u64(rejections.len() as u64);
    for r in &rejections {
        h.push_str(&format!("{r:?}"));
    }
    Gate040RecoveryVerdict {
        status,
        rejections,
        verdict_digest: h.finish(),
    }
}

/// Runs the complete deterministic `SLO-RECOVERY-001` reference campaign on real on-disk
/// `MerkleEpochLedger`, `DurableReferenceLedger`, `HighWaterProtocol`, and
/// `IndependentPrefixOracle` instances under `scratch_root`, cleaning up all temporary
/// directories on completion.
pub fn run_reference_slo_recovery_001_campaign(
    spec: SloRecovery001FixtureSpec,
    scratch_root: &Path,
) -> Result<SloRecovery001QualificationManifest, RecoveryQualificationError> {
    spec.bounds.validate()?;
    fs::create_dir_all(scratch_root)
        .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;

    let mut trials = Vec::with_capacity(REQUIRED_RECOVERY_REGIMES.len());

    // 1. Refusal before positive path: absent/zero profile bounds must fail closed.
    trials.push(trial_missing_profile_bounds(&spec.bounds)?);

    // 2. Refusal before positive path: corrupt authority epoch header must fail closed.
    trials.push(trial_corrupt_authority_header(
        &scratch_root.join("t02_corrupt_header"),
        &spec,
    )?);

    // 3. Backlog boundary: 0 batches after checkpoint (clean checkpoint right at tip).
    trials.push(trial_backlog_boundary(
        "trial:03:backlog-zero",
        RecoveryTrialRegime::BacklogZeroCleanCheckpoint,
        &scratch_root.join("t03_backlog_zero"),
        &spec,
        4,
        0,
    )?);

    // 4. Backlog boundary: limit - 1 batches after checkpoint.
    let limit = spec.bounds.max_replay_tail_batches;
    trials.push(trial_backlog_boundary(
        "trial:04:backlog-limit-minus-one",
        RecoveryTrialRegime::BacklogLimitMinusOne,
        &scratch_root.join("t04_backlog_limit_m1"),
        &spec,
        4,
        limit.saturating_sub(1),
    )?);

    // 5. Backlog boundary: exact limit batches after checkpoint.
    trials.push(trial_backlog_boundary(
        "trial:05:backlog-exact-limit",
        RecoveryTrialRegime::BacklogExactLimit,
        &scratch_root.join("t05_backlog_limit"),
        &spec,
        4,
        limit,
    )?);

    // 6. Backlog boundary: limit + 1 batches after checkpoint MUST refuse fail-closed.
    trials.push(trial_backlog_boundary(
        "trial:06:backlog-limit-plus-one-refused",
        RecoveryTrialRegime::BacklogLimitPlusOneRefused,
        &scratch_root.join("t06_backlog_limit_p1"),
        &spec,
        4,
        limit.saturating_add(1),
    )?);

    // 7. Crash BEFORE checkpoint atomic rename fence (orphaned .fssc.tmp excluded).
    trials.push(trial_crash_before_checkpoint_rename(
        &scratch_root.join("t07_crash_before_cp_rename"),
        &spec,
    )?);

    // 8. Crash AFTER checkpoint publish fence with torn BodyWrite uncommitted tail.
    trials.push(trial_crash_after_checkpoint_torn_tail(
        &scratch_root.join("t08_crash_after_cp_torn_tail"),
        &spec,
    )?);

    // 9. Crash AFTER checkpoint publish fence across CommitSync with committed tail batches.
    trials.push(trial_crash_after_checkpoint_commit_sync(
        &scratch_root.join("t09_crash_after_cp_commit_sync"),
        &spec,
    )?);

    // 10. Corrupt latest checkpoint quarantined with verified fallback to earlier checkpoint.
    trials.push(trial_corrupt_latest_checkpoint_fallback(
        &scratch_root.join("t10_corrupt_latest_cp"),
        &spec,
    )?);

    // 11. Duplicate retry idempotency + conflicting BatchId refusal (no hidden retries).
    trials.push(trial_duplicate_retry_and_conflict(
        &scratch_root.join("t11_duplicate_conflict"),
        &spec,
    )?);

    // 12. Revoked grant refused before serviceable query, then authorized grant succeeds.
    trials.push(trial_revoked_grant_then_authorized(
        &scratch_root.join("t12_revoked_grant"),
        &spec,
    )?);

    // 13. Substituted newer derived index ahead of canonical authority rejected fail-closed.
    trials.push(trial_newer_derived_index_rejected(
        &scratch_root.join("t13_newer_derived_index"),
        &spec,
    )?);

    // Clean up all trial subdirectories so scratch_root ends clean.
    if let Ok(entries) = fs::read_dir(scratch_root) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                let _ = fs::remove_dir_all(&p);
            } else {
                let _ = fs::remove_file(&p);
            }
        }
    }

    let fixture_digest = spec.fixture_digest();
    let trials_digest = SloRecovery001QualificationManifest::compute_trials_digest(&trials);
    let statistics = SloRecovery001Statistics::compute(&trials);
    let statistics_digest = statistics.statistics_digest();
    let manifest_digest = SloRecovery001QualificationManifest::compute_manifest_digest(
        SLO_RECOVERY_001_ID,
        SLO_RECOVERY_001_GATE_ID,
        SloRecovery001PublicStatus::QualifiedScopedLocalProfile,
        &fixture_digest,
        &trials_digest,
        &statistics_digest,
    );

    Ok(SloRecovery001QualificationManifest {
        slo_id: SLO_RECOVERY_001_ID.to_owned(),
        gate_id: SLO_RECOVERY_001_GATE_ID.to_owned(),
        claimed_status: SloRecovery001PublicStatus::QualifiedScopedLocalProfile,
        fixture: spec,
        fixture_digest,
        trials,
        trials_digest,
        statistics,
        statistics_digest,
        manifest_digest,
    })
}

fn zero_digest() -> ContentDigest {
    ContentDigest::new(DigestAlgorithm::Sha256, [0_u8; 32])
}

fn make_delta(
    tag: &str,
    family: &str,
    object_name: &str,
    prior_generation: Option<u64>,
    new_generation: u64,
    step: u64,
) -> Result<EvidenceDelta, RecoveryQualificationError> {
    let start = i128::from(step) * 1_000_000;
    let validity = CaptureInterval::new(TimestampNs(start), TimestampNs(start + 500_000))
        .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
    let object_id = ObjectId::parse(format!("object:{object_name}"))
        .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
    Ok(EvidenceDelta {
        delta_id: format!("delta:{tag}:{step}"),
        family: family.to_owned(),
        object_id,
        prior_generation,
        new_generation,
        validity,
        plane: Plane::Authority,
        payload_digest: ContentDigest::sha256(format!("payload:{tag}:{step}").as_bytes()),
        witness_digest: Some(ContentDigest::sha256(
            format!("witness:{tag}:{step}").as_bytes(),
        )),
        operation_id: None,
    })
}

fn append_tracked_batch(
    ledger: &mut MerkleEpochLedger,
    oracle: &mut IndependentPrefixOracle,
    tag: &str,
    seq: u64,
) -> Result<EvidenceDeltaBatch, RecoveryQualificationError> {
    let family = match seq % 3 {
        0 => "coverage_witness",
        1 => "event_revision",
        _ => "effect_obligation",
    };
    let delta = make_delta(tag, family, &format!("{tag}-{seq}"), None, 1, seq)?;
    let child = ContentDigest::sha256(format!("child:{tag}:{seq}").as_bytes());
    let batch_id = BatchId::parse(format!("batch:{tag}:{seq:04}"))
        .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
    let batch = ledger
        .prepare_batch(batch_id, vec![delta], [child])
        .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
    let _ = ledger
        .append_batch(batch.clone())
        .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
    oracle.record_committed_batch(&batch)?;
    Ok(batch)
}

fn compute_serviceable_query_digest(
    site_lineage: &str,
    principal: &str,
    ordinal: u64,
    state_root: ContentDigest,
    history_root: ContentDigest,
    retrievable_children: u64,
) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text(INTERNAL_QUERY_PROOF_TAG);
    enc.text(site_lineage);
    enc.text(principal);
    enc.u64(ordinal);
    enc.digest(state_root);
    enc.digest(history_root);
    enc.u64(retrievable_children);
    ContentDigest::sha256(&enc.finish())
}

fn epoch_tail_bytes_after(
    inspected: &fss_ledger::EpochLedgerInspection,
    checkpoint_ordinal: u64,
) -> u64 {
    let tip_bytes = inspected.positions.last().map_or(0, |p| p.prefix_len);
    if checkpoint_ordinal == 0 {
        return tip_bytes;
    }
    let cp_end = inspected
        .positions
        .iter()
        .find(|p| p.commit_sequence == checkpoint_ordinal)
        .map_or(0, |p| p.prefix_len);
    tip_bytes.saturating_sub(cp_end)
}

fn measure_cold_and_warm_readonly(
    ledger_dir: &Path,
    site_lineage: &str,
    oracle: &IndependentPrefixOracle,
    grant: &AuthorizedRecoveryReadGrant,
    now_ns: u64,
) -> Result<
    (
        fss_ledger::EpochLedgerInspection,
        u64,
        u64,
        u64,
        u64,
        ContentDigest,
    ),
    RecoveryQualificationError,
> {
    grant.authorize(now_ns).map_err(|reason| {
        RecoveryQualificationError::Execution(format!("grant_refused:{reason}"))
    })?;
    let t_cold = Instant::now();
    let cold_inspected = inspect_epochs_readonly(ledger_dir, site_lineage)
        .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
    oracle.verify_inspection(&cold_inspected)?;
    let cold_us = u64::try_from(t_cold.elapsed().as_micros()).unwrap_or(u64::MAX);
    let cold_bytes = cold_inspected.positions.last().map_or(0, |p| p.prefix_len);

    let t_warm = Instant::now();
    let warm_inspected = inspect_epochs_readonly(ledger_dir, site_lineage)
        .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
    oracle.verify_inspection(&warm_inspected)?;
    let warm_us = u64::try_from(t_warm.elapsed().as_micros()).unwrap_or(u64::MAX);
    let warm_bytes = warm_inspected.positions.last().map_or(0, |p| p.prefix_len);

    let q_digest = compute_serviceable_query_digest(
        site_lineage,
        &grant.principal,
        cold_inspected.head_anchor.commit_sequence,
        cold_inspected.head_anchor.state_root,
        cold_inspected.history_root,
        oracle.retrievable_children().len() as u64,
    );
    Ok((
        cold_inspected,
        cold_us,
        warm_us,
        cold_bytes,
        warm_bytes,
        q_digest,
    ))
}

fn trial_missing_profile_bounds(
    valid_bounds: &RecoveryProfileBounds,
) -> Result<RecoveryTrialRecord, RecoveryQualificationError> {
    let mut missing_cp_bytes = valid_bounds.clone();
    missing_cp_bytes.checkpoint_max_bytes = 0;
    let mut missing_tail = valid_bounds.clone();
    missing_tail.max_replay_tail_batches = 0;
    let mut missing_elapsed = valid_bounds.clone();
    missing_elapsed.max_recovery_elapsed_ms = 0;
    let missing_toml_row =
        RecoveryProfileBounds::from_registry_toml("[[operation]]\nid = \"OTHER\"\n", 16, 5_000);

    let all_refused = missing_cp_bytes.validate().is_err()
        && missing_tail.validate().is_err()
        && missing_elapsed.validate().is_err()
        && missing_toml_row.is_err();

    let empty_fence = CommitFenceWitness {
        committed_ordinal: 0,
        state_root: zero_digest(),
        history_root: zero_digest(),
        last_batch_digest: zero_digest(),
        published_checkpoint_ordinal: 0,
        retrievable_children_count: 0,
        pending_effects_count: 0,
        coverage_witnesses_count: 0,
    };

    Ok(RecoveryTrialRecord {
        trial_id: "trial:01:missing-profile-bounds-refused".to_owned(),
        regime: RecoveryTrialRegime::MissingProfileBoundsRefused,
        pre_cut_fence: empty_fence,
        verified_ordinal: 0,
        loaded_checkpoint_ordinal: 0,
        quarantined_checkpoints: 0,
        replayed_tail_batches: 0,
        replayed_bytes: 0,
        excluded_uncommitted_tail_bytes: 0,
        duplicate_attempt_count: 0,
        retrievable_children_verified: 0,
        oracle_matched: true,
        derived_index_disposition: DerivedIndexDisposition::Aligned,
        first_serviceable_query_ordinal: None,
        first_serviceable_query_digest: None,
        cold_first_query_us: 0,
        warm_query_us: 0,
        cold_bytes_read: 0,
        warm_bytes_read: 0,
        recovery_elapsed_ms: 0,
        disposition: if all_refused {
            RecoveryTrialDisposition::RefusedFailClosed
        } else {
            RecoveryTrialDisposition::FailedContractViolation
        },
        detail_tag: "missing_or_zero_profile_bounds_refused".to_owned(),
    })
}

fn trial_corrupt_authority_header(
    dir: &Path,
    spec: &SloRecovery001FixtureSpec,
) -> Result<RecoveryTrialRecord, RecoveryQualificationError> {
    let _ = fs::remove_dir_all(dir);
    let site = "site:rc42-corrupt-header";
    let cfg = EpochLedgerConfig {
        checkpoint_stride: 0,
        ..EpochLedgerConfig::default()
    };
    let mut oracle = IndependentPrefixOracle::new(site)?;
    {
        let mut ledger = MerkleEpochLedger::open(dir, site, cfg, IncompleteTailPolicy::Reject)
            .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
        for seq in 1..=3_u64 {
            let _ = append_tracked_batch(&mut ledger, &mut oracle, "corrupt", seq)?;
        }
        let cp = ledger
            .force_checkpoint()
            .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
        oracle.record_published_checkpoint(cp.commit_sequence);
    }
    let fence = oracle.fence_witness();

    // Corrupt epoch 0 magic/header bytes directly on disk.
    let epoch0 = fss_ledger::epoch_file_path(&dir.join("epochs"), 0);
    let mut raw =
        fs::read(&epoch0).map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
    if raw.len() >= 16 {
        raw[0] ^= 0xFF;
        raw[10] ^= 0xAA;
    }
    fs::write(&epoch0, &raw).map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;

    let readonly_err = inspect_epochs_readonly(dir, site).is_err();
    let reopen_err =
        MerkleEpochLedger::open(dir, site, cfg, IncompleteTailPolicy::Truncate).is_err();
    let _ = spec;

    Ok(RecoveryTrialRecord {
        trial_id: "trial:02:corrupt-authority-header-refused".to_owned(),
        regime: RecoveryTrialRegime::CorruptAuthorityHeaderRefused,
        pre_cut_fence: fence,
        verified_ordinal: 0,
        loaded_checkpoint_ordinal: 0,
        quarantined_checkpoints: 0,
        replayed_tail_batches: 0,
        replayed_bytes: 0,
        excluded_uncommitted_tail_bytes: 0,
        duplicate_attempt_count: 0,
        retrievable_children_verified: 0,
        oracle_matched: false,
        derived_index_disposition: DerivedIndexDisposition::RebuildRequired,
        first_serviceable_query_ordinal: None,
        first_serviceable_query_digest: None,
        cold_first_query_us: 0,
        warm_query_us: 0,
        cold_bytes_read: 0,
        warm_bytes_read: 0,
        recovery_elapsed_ms: 0,
        disposition: if readonly_err && reopen_err {
            RecoveryTrialDisposition::RefusedFailClosed
        } else {
            RecoveryTrialDisposition::FailedContractViolation
        },
        detail_tag: "corrupt_authority_header_refused_fail_closed".to_owned(),
    })
}

fn trial_backlog_boundary(
    trial_id: &str,
    regime: RecoveryTrialRegime,
    dir: &Path,
    spec: &SloRecovery001FixtureSpec,
    pre_cp_batches: u64,
    post_cp_tail_batches: u64,
) -> Result<RecoveryTrialRecord, RecoveryQualificationError> {
    let _ = fs::remove_dir_all(dir);
    let site = format!("site:rc42-{}", regime.as_str());
    let cfg = EpochLedgerConfig {
        checkpoint_stride: 0,
        ..EpochLedgerConfig::default()
    };
    let mut oracle = IndependentPrefixOracle::new(&site)?;
    let cp_summary: CheckpointSummary;
    {
        let mut ledger = MerkleEpochLedger::open(dir, &site, cfg, IncompleteTailPolicy::Reject)
            .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
        for seq in 1..=pre_cp_batches {
            let _ = append_tracked_batch(&mut ledger, &mut oracle, "bd", seq)?;
        }
        cp_summary = ledger
            .force_checkpoint()
            .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
        oracle.record_published_checkpoint(cp_summary.commit_sequence);
        for offset in 1..=post_cp_tail_batches {
            let seq = pre_cp_batches + offset;
            let _ = append_tracked_batch(&mut ledger, &mut oracle, "bd", seq)?;
        }
    }
    let fence = oracle.fence_witness();

    // Independently verify checkpoint file on disk before reopening.
    let cp_path = checkpoint_file_path(&dir.join("checkpoints"), cp_summary.commit_sequence);
    let (verified_cp, _) =
        read_and_verify_checkpoint(&cp_path, Some(cp_summary.commit_sequence), &site, true)
            .map_err(|e| {
                RecoveryQualificationError::Execution(format!("checkpoint_corrupt:{e:?}"))
            })?;
    if verified_cp.commit_sequence != cp_summary.commit_sequence
        || verified_cp.merkle_state_root != cp_summary.merkle_state_root
    {
        return Err(RecoveryQualificationError::Execution(
            "checkpoint verification mismatch".to_owned(),
        ));
    }

    let t_rec = Instant::now();
    let reopened = MerkleEpochLedger::open(dir, &site, cfg, IncompleteTailPolicy::Reject)
        .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
    let summary = reopened.recovery_summary().clone();
    let loaded_cp_ord = summary
        .loaded_checkpoint
        .as_ref()
        .map_or(0, |c| c.commit_sequence);
    let replayed_tail = summary.replayed_tail_batches;
    let verified_ord = reopened.commit_sequence();
    let full_verify = reopened
        .verify_full_chain()
        .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
    drop(reopened);

    let grant = AuthorizedRecoveryReadGrant::valid(
        "principal:recovery-verifier",
        Some(spec.issued_at_ns.saturating_add(spec.validity_window_ns)),
    );
    let (inspected, cold_us, warm_us, cold_bytes, warm_bytes, q_digest) =
        measure_cold_and_warm_readonly(dir, &site, &oracle, &grant, spec.issued_at_ns + 1_000)?;
    let replayed_bytes = epoch_tail_bytes_after(&inspected, loaded_cp_ord);
    let elapsed_ms = u64::try_from(t_rec.elapsed().as_millis()).unwrap_or(u64::MAX);

    let oracle_ok = verified_ord == fence.committed_ordinal
        && full_verify.head_commit_sequence == fence.committed_ordinal
        && full_verify.state_root == fence.state_root
        && full_verify.history_root == fence.history_root
        && loaded_cp_ord == cp_summary.commit_sequence
        && replayed_tail == post_cp_tail_batches;

    let over_budget = replayed_tail > spec.bounds.max_replay_tail_batches
        || replayed_bytes > spec.bounds.replay_max_bytes
        || cp_summary.file_bytes > spec.bounds.checkpoint_max_bytes
        || elapsed_ms > spec.bounds.max_recovery_elapsed_ms;

    let (disposition, first_ord, first_dig, detail) = if over_budget {
        (
            RecoveryTrialDisposition::RefusedFailClosed,
            None,
            None,
            format!(
                "over_budget_backlog_refused:tail={replayed_tail}:limit={}",
                spec.bounds.max_replay_tail_batches
            ),
        )
    } else if oracle_ok {
        (
            RecoveryTrialDisposition::RecoveredVerifiedWithinBudget,
            Some(verified_ord),
            Some(q_digest),
            format!("verified_boundary_tail={replayed_tail}"),
        )
    } else {
        (
            RecoveryTrialDisposition::FailedContractViolation,
            None,
            None,
            "oracle_mismatch".to_owned(),
        )
    };

    Ok(RecoveryTrialRecord {
        trial_id: trial_id.to_owned(),
        regime,
        pre_cut_fence: fence,
        verified_ordinal: verified_ord,
        loaded_checkpoint_ordinal: loaded_cp_ord,
        quarantined_checkpoints: summary.quarantined_checkpoints.len() as u64,
        replayed_tail_batches: replayed_tail,
        replayed_bytes,
        excluded_uncommitted_tail_bytes: 0,
        duplicate_attempt_count: 0,
        retrievable_children_verified: oracle.retrievable_children().len() as u64,
        oracle_matched: oracle_ok,
        derived_index_disposition: DerivedIndexDisposition::Aligned,
        first_serviceable_query_ordinal: first_ord,
        first_serviceable_query_digest: first_dig,
        cold_first_query_us: cold_us,
        warm_query_us: warm_us,
        cold_bytes_read: cold_bytes,
        warm_bytes_read: warm_bytes,
        recovery_elapsed_ms: elapsed_ms,
        disposition,
        detail_tag: detail,
    })
}

fn trial_crash_before_checkpoint_rename(
    dir: &Path,
    spec: &SloRecovery001FixtureSpec,
) -> Result<RecoveryTrialRecord, RecoveryQualificationError> {
    let _ = fs::remove_dir_all(dir);
    let site = "site:rc42-crash-before-cp-rename";
    let cfg = EpochLedgerConfig {
        checkpoint_stride: 0,
        ..EpochLedgerConfig::default()
    };
    let mut oracle = IndependentPrefixOracle::new(site)?;
    let cp1: CheckpointSummary;
    {
        let mut ledger = MerkleEpochLedger::open(dir, site, cfg, IncompleteTailPolicy::Reject)
            .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
        for seq in 1..=3_u64 {
            let _ = append_tracked_batch(&mut ledger, &mut oracle, "precp", seq)?;
        }
        cp1 = ledger
            .force_checkpoint()
            .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
        oracle.record_published_checkpoint(cp1.commit_sequence);
        for seq in 4..=6_u64 {
            let _ = append_tracked_batch(&mut ledger, &mut oracle, "precp", seq)?;
        }
    }
    let fence = oracle.fence_witness();

    // Simulate process loss BEFORE atomic rename of checkpoint at ordinal 6 by leaving an
    // uncommitted staged `.seq-00000000000000000006.fssc.tmp` partial artifact on disk.
    let staged_tmp = dir
        .join("checkpoints")
        .join(".seq-00000000000000000006.fssc.tmp");
    let staged_bytes = b"FSSC\x00\x02UNCOMMITTED_STAGED_CHECKPOINT_PRE_RENAME";
    fs::write(&staged_tmp, staged_bytes)
        .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;

    let t_rec = Instant::now();
    let reopened = MerkleEpochLedger::open(dir, site, cfg, IncompleteTailPolicy::Reject)
        .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
    let summary = reopened.recovery_summary().clone();
    let loaded_cp = summary
        .loaded_checkpoint
        .as_ref()
        .map_or(0, |c| c.commit_sequence);
    let verified_ord = reopened.commit_sequence();
    drop(reopened);

    let grant = AuthorizedRecoveryReadGrant::valid(
        "principal:recovery-verifier",
        Some(spec.issued_at_ns.saturating_add(spec.validity_window_ns)),
    );
    let (inspected, cold_us, warm_us, cold_bytes, warm_bytes, q_digest) =
        measure_cold_and_warm_readonly(dir, site, &oracle, &grant, spec.issued_at_ns + 1_000)?;
    let replayed_bytes = epoch_tail_bytes_after(&inspected, loaded_cp);
    let elapsed_ms = u64::try_from(t_rec.elapsed().as_millis()).unwrap_or(u64::MAX);

    let oracle_ok = loaded_cp == cp1.commit_sequence
        && summary.replayed_tail_batches == 3
        && verified_ord == fence.committed_ordinal;

    Ok(RecoveryTrialRecord {
        trial_id: "trial:07:crash-before-checkpoint-rename-fence".to_owned(),
        regime: RecoveryTrialRegime::CrashBeforeCheckpointRenameFence,
        pre_cut_fence: fence,
        verified_ordinal: verified_ord,
        loaded_checkpoint_ordinal: loaded_cp,
        quarantined_checkpoints: summary.quarantined_checkpoints.len() as u64,
        replayed_tail_batches: summary.replayed_tail_batches,
        replayed_bytes,
        excluded_uncommitted_tail_bytes: staged_bytes.len() as u64,
        duplicate_attempt_count: 0,
        retrievable_children_verified: oracle.retrievable_children().len() as u64,
        oracle_matched: oracle_ok,
        derived_index_disposition: DerivedIndexDisposition::Aligned,
        first_serviceable_query_ordinal: oracle_ok.then_some(verified_ord),
        first_serviceable_query_digest: oracle_ok.then_some(q_digest),
        cold_first_query_us: cold_us,
        warm_query_us: warm_us,
        cold_bytes_read: cold_bytes,
        warm_bytes_read: warm_bytes,
        recovery_elapsed_ms: elapsed_ms,
        disposition: if oracle_ok {
            RecoveryTrialDisposition::RecoveredVerifiedWithinBudget
        } else {
            RecoveryTrialDisposition::FailedContractViolation
        },
        detail_tag: "orphaned_checkpoint_tmp_excluded_prior_cp_plus_tail_verified".to_owned(),
    })
}

fn trial_crash_after_checkpoint_torn_tail(
    dir: &Path,
    spec: &SloRecovery001FixtureSpec,
) -> Result<RecoveryTrialRecord, RecoveryQualificationError> {
    let _ = fs::remove_dir_all(dir);
    let site = "site:rc42-crash-after-cp-torn-tail";
    let cfg = EpochLedgerConfig {
        checkpoint_stride: 0,
        ..EpochLedgerConfig::default()
    };
    let mut oracle = IndependentPrefixOracle::new(site)?;
    let cp_ord: u64;
    let torn_bytes: u64;
    {
        let mut ledger = MerkleEpochLedger::open(dir, site, cfg, IncompleteTailPolicy::Reject)
            .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
        for seq in 1..=4_u64 {
            let _ = append_tracked_batch(&mut ledger, &mut oracle, "torn", seq)?;
        }
        let cp = ledger
            .force_checkpoint()
            .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
        cp_ord = cp.commit_sequence;
        oracle.record_published_checkpoint(cp_ord);
        for seq in 5..=6_u64 {
            let _ = append_tracked_batch(&mut ledger, &mut oracle, "torn", seq)?;
        }
        // Inject deterministic BodyWrite crash on ordinal 7 -> leaves torn uncommitted tail.
        let epoch_path = fss_ledger::epoch_file_path(&dir.join("epochs"), 0);
        let size_before = fs::metadata(&epoch_path)
            .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?
            .len();
        ledger.fail_journal_after_phase(AppendPhase::BodyWrite);
        let d7 = make_delta("torn", "event_revision", "torn-7", None, 1, 7)?;
        let b7 = ledger
            .prepare_batch(
                BatchId::parse("batch:torn:0007")
                    .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?,
                vec![d7],
                [ContentDigest::sha256(b"child:torn:7")],
            )
            .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
        let append_res = ledger.append_batch(b7);
        if append_res.is_ok() {
            return Err(RecoveryQualificationError::Execution(
                "expected BodyWrite crash injection failure".to_owned(),
            ));
        }
        // Truncate the just-written partial record by 12 bytes to guarantee an incomplete tail.
        let mut f = OpenOptions::new()
            .write(true)
            .open(&epoch_path)
            .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
        let size_after = f
            .seek(SeekFrom::End(0))
            .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
        let target_len = size_before
            .saturating_add(16)
            .min(size_after.saturating_sub(1));
        f.set_len(target_len)
            .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
        f.sync_all()
            .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
        torn_bytes = target_len.saturating_sub(size_before);
    }
    let fence = oracle.fence_witness();

    // 1. Strict Reject policy MUST refuse the uncommitted torn tail fail-closed.
    let reject_refused =
        MerkleEpochLedger::open(dir, site, cfg, IncompleteTailPolicy::Reject).is_err();
    // 2. Read-only inspection MUST report incomplete_tail == true while matching committed prefix 6.
    let pre_repair_ro = inspect_epochs_readonly(dir, site)
        .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
    let ro_flagged_tail = pre_repair_ro.incomplete_tail;
    oracle.verify_inspection(&pre_repair_ro)?;

    // 3. Explicit Truncate policy quarantines uncommitted tail and recovers exact committed head 6.
    let t_rec = Instant::now();
    let reopened = MerkleEpochLedger::open(dir, site, cfg, IncompleteTailPolicy::Truncate)
        .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
    let summary = reopened.recovery_summary().clone();
    let loaded_cp = summary
        .loaded_checkpoint
        .as_ref()
        .map_or(0, |c| c.commit_sequence);
    let verified_ord = reopened.commit_sequence();
    let quarantined_tail = summary.truncated_tail_quarantine.is_some();
    drop(reopened);

    let grant = AuthorizedRecoveryReadGrant::valid(
        "principal:recovery-verifier",
        Some(spec.issued_at_ns.saturating_add(spec.validity_window_ns)),
    );
    let (inspected, cold_us, warm_us, cold_bytes, warm_bytes, q_digest) =
        measure_cold_and_warm_readonly(dir, site, &oracle, &grant, spec.issued_at_ns + 1_000)?;
    let replayed_bytes = epoch_tail_bytes_after(&inspected, loaded_cp);
    let elapsed_ms = u64::try_from(t_rec.elapsed().as_millis()).unwrap_or(u64::MAX);

    let oracle_ok = reject_refused
        && ro_flagged_tail
        && quarantined_tail
        && !inspected.incomplete_tail
        && loaded_cp == cp_ord
        && verified_ord == fence.committed_ordinal
        && torn_bytes > 0;

    Ok(RecoveryTrialRecord {
        trial_id: "trial:08:crash-after-checkpoint-torn-tail".to_owned(),
        regime: RecoveryTrialRegime::CrashAfterCheckpointTornTail,
        pre_cut_fence: fence,
        verified_ordinal: verified_ord,
        loaded_checkpoint_ordinal: loaded_cp,
        quarantined_checkpoints: summary.quarantined_checkpoints.len() as u64,
        replayed_tail_batches: summary.replayed_tail_batches,
        replayed_bytes,
        excluded_uncommitted_tail_bytes: torn_bytes,
        duplicate_attempt_count: 0,
        retrievable_children_verified: oracle.retrievable_children().len() as u64,
        oracle_matched: oracle_ok,
        derived_index_disposition: DerivedIndexDisposition::Aligned,
        first_serviceable_query_ordinal: oracle_ok.then_some(verified_ord),
        first_serviceable_query_digest: oracle_ok.then_some(q_digest),
        cold_first_query_us: cold_us,
        warm_query_us: warm_us,
        cold_bytes_read: cold_bytes,
        warm_bytes_read: warm_bytes,
        recovery_elapsed_ms: elapsed_ms,
        disposition: if oracle_ok {
            RecoveryTrialDisposition::RecoveredVerifiedWithinBudget
        } else {
            RecoveryTrialDisposition::FailedContractViolation
        },
        detail_tag: "reject_refused_torn_tail_then_truncate_quarantined_and_recovered".to_owned(),
    })
}

fn trial_crash_after_checkpoint_commit_sync(
    dir: &Path,
    spec: &SloRecovery001FixtureSpec,
) -> Result<RecoveryTrialRecord, RecoveryQualificationError> {
    let _ = fs::remove_dir_all(dir);
    let site = "site:rc42-crash-after-cp-commit-sync";
    let cfg = EpochLedgerConfig {
        checkpoint_stride: 0,
        ..EpochLedgerConfig::default()
    };
    let mut oracle = IndependentPrefixOracle::new(site)?;
    let cp_ord: u64;
    let mut reconciled_committed = false;
    {
        let mut ledger = MerkleEpochLedger::open(dir, site, cfg, IncompleteTailPolicy::Reject)
            .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
        for seq in 1..=3_u64 {
            let _ = append_tracked_batch(&mut ledger, &mut oracle, "sync", seq)?;
        }
        let cp = ledger
            .force_checkpoint()
            .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
        cp_ord = cp.commit_sequence;
        oracle.record_published_checkpoint(cp_ord);

        // Inject CommitSync boundary fault on batch 4 (bytes written & synced, caller lost ACK).
        ledger.fail_journal_after_phase(AppendPhase::CommitSync);
        let d4 = make_delta("sync", "coverage_witness", "sync-4", None, 1, 4)?;
        let b4 = ledger
            .prepare_batch(
                BatchId::parse("batch:sync:0004")
                    .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?,
                vec![d4],
                [ContentDigest::sha256(b"child:sync:4")],
            )
            .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
        let append_res = ledger.append_batch(b4.clone());
        if append_res.is_err() {
            match ledger.reconcile_pending(IncompleteTailPolicy::Reject) {
                Ok(EpochAppendReconciliation::Committed(rec)) if rec.sequence == 4 => {
                    reconciled_committed = true;
                    oracle.record_committed_batch(&b4)?;
                }
                other => {
                    return Err(RecoveryQualificationError::Execution(format!(
                        "unexpected CommitSync reconciliation result: {other:?}"
                    )));
                }
            }
        }
    }
    let fence = oracle.fence_witness();

    let t_rec = Instant::now();
    let reopened = MerkleEpochLedger::open(dir, site, cfg, IncompleteTailPolicy::Reject)
        .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
    let summary = reopened.recovery_summary().clone();
    let loaded_cp = summary
        .loaded_checkpoint
        .as_ref()
        .map_or(0, |c| c.commit_sequence);
    let verified_ord = reopened.commit_sequence();
    drop(reopened);

    let grant = AuthorizedRecoveryReadGrant::valid(
        "principal:recovery-verifier",
        Some(spec.issued_at_ns.saturating_add(spec.validity_window_ns)),
    );
    let (inspected, cold_us, warm_us, cold_bytes, warm_bytes, q_digest) =
        measure_cold_and_warm_readonly(dir, site, &oracle, &grant, spec.issued_at_ns + 1_000)?;
    let replayed_bytes = epoch_tail_bytes_after(&inspected, loaded_cp);
    let elapsed_ms = u64::try_from(t_rec.elapsed().as_millis()).unwrap_or(u64::MAX);

    let oracle_ok = reconciled_committed
        && loaded_cp == cp_ord
        && verified_ord == fence.committed_ordinal
        && summary.replayed_tail_batches == 1;

    Ok(RecoveryTrialRecord {
        trial_id: "trial:09:crash-after-checkpoint-commit-sync".to_owned(),
        regime: RecoveryTrialRegime::CrashAfterCheckpointCommittedTailSync,
        pre_cut_fence: fence,
        verified_ordinal: verified_ord,
        loaded_checkpoint_ordinal: loaded_cp,
        quarantined_checkpoints: summary.quarantined_checkpoints.len() as u64,
        replayed_tail_batches: summary.replayed_tail_batches,
        replayed_bytes,
        excluded_uncommitted_tail_bytes: 0,
        duplicate_attempt_count: 0,
        retrievable_children_verified: oracle.retrievable_children().len() as u64,
        oracle_matched: oracle_ok,
        derived_index_disposition: DerivedIndexDisposition::Aligned,
        first_serviceable_query_ordinal: oracle_ok.then_some(verified_ord),
        first_serviceable_query_digest: oracle_ok.then_some(q_digest),
        cold_first_query_us: cold_us,
        warm_query_us: warm_us,
        cold_bytes_read: cold_bytes,
        warm_bytes_read: warm_bytes,
        recovery_elapsed_ms: elapsed_ms,
        disposition: if oracle_ok {
            RecoveryTrialDisposition::RecoveredVerifiedWithinBudget
        } else {
            RecoveryTrialDisposition::FailedContractViolation
        },
        detail_tag: "commit_sync_reconciled_zero_loss_replayed_after_checkpoint".to_owned(),
    })
}

fn trial_corrupt_latest_checkpoint_fallback(
    dir: &Path,
    spec: &SloRecovery001FixtureSpec,
) -> Result<RecoveryTrialRecord, RecoveryQualificationError> {
    let _ = fs::remove_dir_all(dir);
    let site = "site:rc42-corrupt-latest-cp";
    let cfg = EpochLedgerConfig {
        checkpoint_stride: 0,
        ..EpochLedgerConfig::default()
    };
    let mut oracle = IndependentPrefixOracle::new(site)?;
    let cp1_ord: u64;
    let cp2_ord: u64;
    {
        let mut ledger = MerkleEpochLedger::open(dir, site, cfg, IncompleteTailPolicy::Reject)
            .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
        for seq in 1..=3_u64 {
            let _ = append_tracked_batch(&mut ledger, &mut oracle, "cpfb", seq)?;
        }
        let cp1 = ledger
            .force_checkpoint()
            .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
        cp1_ord = cp1.commit_sequence;
        oracle.record_published_checkpoint(cp1_ord);
        for seq in 4..=6_u64 {
            let _ = append_tracked_batch(&mut ledger, &mut oracle, "cpfb", seq)?;
        }
        let cp2 = ledger
            .force_checkpoint()
            .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
        cp2_ord = cp2.commit_sequence;
        oracle.record_published_checkpoint(cp2_ord);
        for seq in 7..=8_u64 {
            let _ = append_tracked_batch(&mut ledger, &mut oracle, "cpfb", seq)?;
        }
    }
    let fence = oracle.fence_witness();

    // Flip a byte inside the newest checkpoint file (ordinal 6).
    let cp2_path = checkpoint_file_path(&dir.join("checkpoints"), cp2_ord);
    let mut cp2_bytes =
        fs::read(&cp2_path).map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
    if let Some(last) = cp2_bytes.last_mut() {
        *last ^= 0x55;
    }
    fs::write(&cp2_path, &cp2_bytes)
        .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;

    let t_rec = Instant::now();
    let reopened = MerkleEpochLedger::open(dir, site, cfg, IncompleteTailPolicy::Reject)
        .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
    let summary = reopened.recovery_summary().clone();
    let loaded_cp = summary
        .loaded_checkpoint
        .as_ref()
        .map_or(0, |c| c.commit_sequence);
    let verified_ord = reopened.commit_sequence();
    drop(reopened);

    let grant = AuthorizedRecoveryReadGrant::valid(
        "principal:recovery-verifier",
        Some(spec.issued_at_ns.saturating_add(spec.validity_window_ns)),
    );
    let (inspected, cold_us, warm_us, cold_bytes, warm_bytes, q_digest) =
        measure_cold_and_warm_readonly(dir, site, &oracle, &grant, spec.issued_at_ns + 1_000)?;
    let replayed_bytes = epoch_tail_bytes_after(&inspected, loaded_cp);
    let elapsed_ms = u64::try_from(t_rec.elapsed().as_millis()).unwrap_or(u64::MAX);

    let oracle_ok = loaded_cp == cp1_ord
        && summary.quarantined_checkpoints.len() == 1
        && summary.replayed_tail_batches == 5
        && verified_ord == fence.committed_ordinal;

    Ok(RecoveryTrialRecord {
        trial_id: "trial:10:corrupt-latest-checkpoint-fallback".to_owned(),
        regime: RecoveryTrialRegime::CorruptLatestCheckpointFallback,
        pre_cut_fence: fence,
        verified_ordinal: verified_ord,
        loaded_checkpoint_ordinal: loaded_cp,
        quarantined_checkpoints: summary.quarantined_checkpoints.len() as u64,
        replayed_tail_batches: summary.replayed_tail_batches,
        replayed_bytes,
        excluded_uncommitted_tail_bytes: 0,
        duplicate_attempt_count: 0,
        retrievable_children_verified: oracle.retrievable_children().len() as u64,
        oracle_matched: oracle_ok,
        derived_index_disposition: DerivedIndexDisposition::Aligned,
        first_serviceable_query_ordinal: oracle_ok.then_some(verified_ord),
        first_serviceable_query_digest: oracle_ok.then_some(q_digest),
        cold_first_query_us: cold_us,
        warm_query_us: warm_us,
        cold_bytes_read: cold_bytes,
        warm_bytes_read: warm_bytes,
        recovery_elapsed_ms: elapsed_ms,
        disposition: if oracle_ok {
            RecoveryTrialDisposition::RecoveredVerifiedWithinBudget
        } else {
            RecoveryTrialDisposition::FailedContractViolation
        },
        detail_tag: "corrupt_checkpoint_quarantined_fallback_to_prior_checkpoint".to_owned(),
    })
}

fn trial_duplicate_retry_and_conflict(
    dir: &Path,
    spec: &SloRecovery001FixtureSpec,
) -> Result<RecoveryTrialRecord, RecoveryQualificationError> {
    let _ = fs::remove_dir_all(dir);
    let site = "site:rc42-duplicate-conflict";
    let cfg = EpochLedgerConfig {
        checkpoint_stride: 0,
        ..EpochLedgerConfig::default()
    };
    let mut oracle = IndependentPrefixOracle::new(site)?;
    let cp_ord: u64;
    let mut duplicate_attempts = 0_u64;
    let conflict_refused: bool;
    {
        let mut ledger = MerkleEpochLedger::open(dir, site, cfg, IncompleteTailPolicy::Reject)
            .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
        let b1 = append_tracked_batch(&mut ledger, &mut oracle, "dup", 1)?;
        let b2 = append_tracked_batch(&mut ledger, &mut oracle, "dup", 2)?;
        let cp = ledger
            .force_checkpoint()
            .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
        cp_ord = cp.commit_sequence;
        oracle.record_published_checkpoint(cp_ord);
        let b3 = append_tracked_batch(&mut ledger, &mut oracle, "dup", 3)?;

        // 1. Exact duplicate retry of already-committed batch 3 -> rejected with DuplicateBatch
        //    (no hidden retry, no duplicate commit).
        match ledger.append_batch(b3) {
            Err(
                EpochLedgerError::DuplicateBatch { .. }
                | EpochLedgerError::InvalidSuccessorAnchor { .. },
            ) => {
                duplicate_attempts = duplicate_attempts.saturating_add(1);
            }
            other => {
                return Err(RecoveryQualificationError::Execution(format!(
                    "expected duplicate batch rejection on v2 ledger, got {other:?}"
                )));
            }
        }

        // 2. Conflicting payload reusing committed BatchId on DurableReferenceLedger MUST return
        //    ERR-LEDGER-DURABLE-BATCH-ID-CONFLICT-001.
        let v1_path = dir.join("conflict_check.fssj");
        let mut durable =
            DurableReferenceLedger::open(&v1_path, site, IncompleteTailPolicy::Reject)
                .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
        let d_a = make_delta("dup", "event_revision", "v1-a", None, 1, 1)?;
        let v1_b1 = durable
            .prepare_batch(b1.batch_id.clone(), vec![d_a], vec![])
            .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
        let _ = durable
            .append(v1_b1)
            .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
        let d_conflict = make_delta("dup-conflict", "event_revision", "v1-b", None, 1, 2)?;
        let v1_conflict = durable
            .prepare_batch(b1.batch_id.clone(), vec![d_conflict], vec![])
            .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
        match durable.append(v1_conflict) {
            Err(DurableLedgerError::BatchIdConflict { .. }) => {
                conflict_refused = true;
            }
            other => {
                return Err(RecoveryQualificationError::Execution(format!(
                    "expected {ERR_LEDGER_DURABLE_BATCH_ID_CONFLICT_001}, got {other:?}"
                )));
            }
        }
        let _ = b2;
    }
    let fence = oracle.fence_witness();

    let t_rec = Instant::now();
    let reopened = MerkleEpochLedger::open(dir, site, cfg, IncompleteTailPolicy::Reject)
        .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
    let summary = reopened.recovery_summary().clone();
    let loaded_cp = summary
        .loaded_checkpoint
        .as_ref()
        .map_or(0, |c| c.commit_sequence);
    let verified_ord = reopened.commit_sequence();
    drop(reopened);

    let grant = AuthorizedRecoveryReadGrant::valid(
        "principal:recovery-verifier",
        Some(spec.issued_at_ns.saturating_add(spec.validity_window_ns)),
    );
    let (inspected, cold_us, warm_us, cold_bytes, warm_bytes, q_digest) =
        measure_cold_and_warm_readonly(dir, site, &oracle, &grant, spec.issued_at_ns + 1_000)?;
    let replayed_bytes = epoch_tail_bytes_after(&inspected, loaded_cp);
    let elapsed_ms = u64::try_from(t_rec.elapsed().as_millis()).unwrap_or(u64::MAX);

    let oracle_ok = duplicate_attempts == 1
        && conflict_refused
        && loaded_cp == cp_ord
        && verified_ord == fence.committed_ordinal;

    Ok(RecoveryTrialRecord {
        trial_id: "trial:11:duplicate-retry-and-conflict-refused".to_owned(),
        regime: RecoveryTrialRegime::DuplicateRetryAndConflictRefused,
        pre_cut_fence: fence,
        verified_ordinal: verified_ord,
        loaded_checkpoint_ordinal: loaded_cp,
        quarantined_checkpoints: 0,
        replayed_tail_batches: summary.replayed_tail_batches,
        replayed_bytes,
        excluded_uncommitted_tail_bytes: 0,
        duplicate_attempt_count: duplicate_attempts,
        retrievable_children_verified: oracle.retrievable_children().len() as u64,
        oracle_matched: oracle_ok,
        derived_index_disposition: DerivedIndexDisposition::Aligned,
        first_serviceable_query_ordinal: oracle_ok.then_some(verified_ord),
        first_serviceable_query_digest: oracle_ok.then_some(q_digest),
        cold_first_query_us: cold_us,
        warm_query_us: warm_us,
        cold_bytes_read: cold_bytes,
        warm_bytes_read: warm_bytes,
        recovery_elapsed_ms: elapsed_ms,
        disposition: if oracle_ok {
            RecoveryTrialDisposition::RecoveredVerifiedWithinBudget
        } else {
            RecoveryTrialDisposition::FailedContractViolation
        },
        detail_tag: "duplicate_retry_counted_conflict_refused_zero_hidden_retries".to_owned(),
    })
}

fn trial_revoked_grant_then_authorized(
    dir: &Path,
    spec: &SloRecovery001FixtureSpec,
) -> Result<RecoveryTrialRecord, RecoveryQualificationError> {
    let _ = fs::remove_dir_all(dir);
    let site = "site:rc42-revoked-grant";
    let cfg = EpochLedgerConfig {
        checkpoint_stride: 0,
        ..EpochLedgerConfig::default()
    };
    let mut oracle = IndependentPrefixOracle::new(site)?;
    let cp_ord: u64;
    {
        let mut ledger = MerkleEpochLedger::open(dir, site, cfg, IncompleteTailPolicy::Reject)
            .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
        for seq in 1..=4_u64 {
            let _ = append_tracked_batch(&mut ledger, &mut oracle, "grant", seq)?;
        }
        let cp = ledger
            .force_checkpoint()
            .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
        cp_ord = cp.commit_sequence;
        oracle.record_published_checkpoint(cp_ord);
        let _ = append_tracked_batch(&mut ledger, &mut oracle, "grant", 5)?;
    }
    let fence = oracle.fence_witness();

    let t_rec = Instant::now();
    // 1. Revoked grant MUST be refused BEFORE any recovered query is served.
    let mut revoked = AuthorizedRecoveryReadGrant::valid(
        "principal:revoked-reader",
        Some(spec.issued_at_ns.saturating_add(spec.validity_window_ns)),
    );
    revoked.revoked = true;
    let revoked_refused =
        measure_cold_and_warm_readonly(dir, site, &oracle, &revoked, spec.issued_at_ns + 1_000)
            .is_err();

    // 2. Expired grant MUST also be refused.
    let expired =
        AuthorizedRecoveryReadGrant::valid("principal:expired-reader", Some(spec.issued_at_ns));
    let expired_refused =
        measure_cold_and_warm_readonly(dir, site, &oracle, &expired, spec.issued_at_ns + 1_000)
            .is_err();

    // 3. Valid authorized grant serves the exact verified recovered head.
    let valid = AuthorizedRecoveryReadGrant::valid(
        "principal:authorized-operator",
        Some(spec.issued_at_ns.saturating_add(spec.validity_window_ns)),
    );
    let (inspected, cold_us, warm_us, cold_bytes, warm_bytes, q_digest) =
        measure_cold_and_warm_readonly(dir, site, &oracle, &valid, spec.issued_at_ns + 1_000)?;
    let replayed_bytes = epoch_tail_bytes_after(&inspected, cp_ord);
    let elapsed_ms = u64::try_from(t_rec.elapsed().as_millis()).unwrap_or(u64::MAX);

    let oracle_ok = revoked_refused
        && expired_refused
        && inspected.head_anchor.commit_sequence == fence.committed_ordinal;

    Ok(RecoveryTrialRecord {
        trial_id: "trial:12:revoked-grant-refused-then-authorized".to_owned(),
        regime: RecoveryTrialRegime::RevokedGrantRefusedThenAuthorizedRead,
        pre_cut_fence: fence,
        verified_ordinal: inspected.head_anchor.commit_sequence,
        loaded_checkpoint_ordinal: cp_ord,
        quarantined_checkpoints: 0,
        replayed_tail_batches: inspected.head_anchor.commit_sequence.saturating_sub(cp_ord),
        replayed_bytes,
        excluded_uncommitted_tail_bytes: 0,
        duplicate_attempt_count: 0,
        retrievable_children_verified: oracle.retrievable_children().len() as u64,
        oracle_matched: oracle_ok,
        derived_index_disposition: DerivedIndexDisposition::Aligned,
        first_serviceable_query_ordinal: oracle_ok.then_some(inspected.head_anchor.commit_sequence),
        first_serviceable_query_digest: oracle_ok.then_some(q_digest),
        cold_first_query_us: cold_us,
        warm_query_us: warm_us,
        cold_bytes_read: cold_bytes,
        warm_bytes_read: warm_bytes,
        recovery_elapsed_ms: elapsed_ms,
        disposition: if oracle_ok {
            RecoveryTrialDisposition::RecoveredVerifiedWithinBudget
        } else {
            RecoveryTrialDisposition::FailedContractViolation
        },
        detail_tag: "revoked_and_expired_grants_refused_authorized_query_served".to_owned(),
    })
}

fn trial_newer_derived_index_rejected(
    dir: &Path,
    spec: &SloRecovery001FixtureSpec,
) -> Result<RecoveryTrialRecord, RecoveryQualificationError> {
    let _ = fs::remove_dir_all(dir);
    let site = "site:rc42-newer-derived-index";
    let cfg = EpochLedgerConfig {
        checkpoint_stride: 0,
        ..EpochLedgerConfig::default()
    };
    let mut oracle = IndependentPrefixOracle::new(site)?;
    let oracle_limits = OracleLimits::new(1024, 1024)
        .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
    let mut mem_oracle = LedgerOracle::new(site, oracle_limits)
        .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
    let cp_ord: u64;
    {
        let mut ledger = MerkleEpochLedger::open(dir, site, cfg, IncompleteTailPolicy::Reject)
            .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
        for seq in 1..=3_u64 {
            let b = append_tracked_batch(&mut ledger, &mut oracle, "didx", seq)?;
            let ob = mem_oracle
                .prepare_batch(b.batch_id, b.deltas, b.children)
                .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
            let _ = mem_oracle
                .append(ob)
                .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
        }
        let cp = ledger
            .force_checkpoint()
            .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
        cp_ord = cp.commit_sequence;
        oracle.record_published_checkpoint(cp_ord);
    }
    let fence = oracle.fence_witness();

    // Fabricate/substitute a derived index claiming commit_sequence = head + 5 (ahead of authority!).
    let mut ahead_anchor = mem_oracle.head_anchor().clone();
    ahead_anchor.commit_sequence = ahead_anchor.commit_sequence.saturating_add(5);
    ahead_anchor.state_root = ContentDigest::sha256(b"substituted-newer-derived-index-state");
    let ahead_cursor = LedgerReplayCursor::new(
        ahead_anchor.clone(),
        ContentDigest::sha256(b"substituted-newer-derived-history"),
    )
    .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
    let gen_pin = DerivedGenerationPin {
        cache_kind: DerivedCacheKind::Projection,
        cache_id: "proj:rc42-main".to_owned(),
        schema_epoch: ahead_anchor.schema_epoch,
        policy_epoch: ahead_anchor.policy_epoch,
        privacy_epoch: ahead_anchor.privacy_epoch,
        adapter_registry_epoch: ahead_anchor.adapter_registry_epoch,
        package_generation: 1,
        preprocess_generation: 1,
        numeric_generation: 1,
        kernel_generation: 1,
        memory_generation: 1,
        calibration_generation: 1,
        model_digest: None,
    };
    let substituted_watermark = DerivedHighWaterState::new(
        gen_pin.clone(),
        ahead_cursor,
        ContentDigest::sha256(b"substituted-newer-derived-state"),
    )
    .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;

    let t_rec = Instant::now();
    let budget = ReplayPageBudget::new(16, 1_048_576)
        .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
    let plan = HighWaterProtocol::evaluate_oracle(
        &mem_oracle,
        &substituted_watermark,
        &gen_pin,
        budget,
        false,
    )
    .map_err(|e| RecoveryQualificationError::Execution(e.to_string()))?;
    let derived_disposition = match plan {
        HighWaterPlan::RebuildRequired {
            reason: RebuildReason::CursorAheadOfHead,
            ..
        } => DerivedIndexDisposition::NewerDerivedIndexRejected,
        _ => DerivedIndexDisposition::Aligned,
    };

    let grant = AuthorizedRecoveryReadGrant::valid(
        "principal:recovery-verifier",
        Some(spec.issued_at_ns.saturating_add(spec.validity_window_ns)),
    );
    let (inspected, cold_us, warm_us, cold_bytes, warm_bytes, q_digest) =
        measure_cold_and_warm_readonly(dir, site, &oracle, &grant, spec.issued_at_ns + 1_000)?;
    let replayed_bytes = epoch_tail_bytes_after(&inspected, cp_ord);
    let elapsed_ms = u64::try_from(t_rec.elapsed().as_millis()).unwrap_or(u64::MAX);

    let oracle_ok = derived_disposition == DerivedIndexDisposition::NewerDerivedIndexRejected
        && inspected.head_anchor.commit_sequence == fence.committed_ordinal;

    Ok(RecoveryTrialRecord {
        trial_id: "trial:13:newer-derived-index-substitution-rejected".to_owned(),
        regime: RecoveryTrialRegime::NewerDerivedIndexSubstitutionRejected,
        pre_cut_fence: fence,
        verified_ordinal: inspected.head_anchor.commit_sequence,
        loaded_checkpoint_ordinal: cp_ord,
        quarantined_checkpoints: 0,
        replayed_tail_batches: 0,
        replayed_bytes,
        excluded_uncommitted_tail_bytes: 0,
        duplicate_attempt_count: 0,
        retrievable_children_verified: oracle.retrievable_children().len() as u64,
        oracle_matched: oracle_ok,
        derived_index_disposition: derived_disposition,
        first_serviceable_query_ordinal: oracle_ok.then_some(inspected.head_anchor.commit_sequence),
        first_serviceable_query_digest: oracle_ok.then_some(q_digest),
        cold_first_query_us: cold_us,
        warm_query_us: warm_us,
        cold_bytes_read: cold_bytes,
        warm_bytes_read: warm_bytes,
        recovery_elapsed_ms: elapsed_ms,
        disposition: if oracle_ok {
            RecoveryTrialDisposition::RecoveredVerifiedWithinBudget
        } else {
            RecoveryTrialDisposition::FailedContractViolation
        },
        detail_tag: "newer_derived_index_rejected_cursor_ahead_of_head_rebuild_required".to_owned(),
    })
}

/// Formats a [`ContentDigest`] identically to `slo_ingest_001::format_digest_hex`.
#[must_use]
pub fn recovery_digest_text(digest: ContentDigest) -> String {
    format_digest_hex(digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn Error>>;

    #[test]
    fn rc42_recovery_receipt_versioned_migration_rollback_and_corruption_refusals() -> TestResult {
        let base = RecoveryReceiptRecord {
            site_lineage: "site:rc42-codec".to_owned(),
            committed_authority_ordinal: 12,
            checkpoint_verified_ordinal: 8,
            replayed_tail_batches: 4,
            replayed_bytes: 4096,
            excluded_uncommitted_tail_bytes: 16,
            authority_state_root: ContentDigest::sha256(b"state-root-12"),
            authority_history_root: ContentDigest::sha256(b"history-root-12"),
            retrievable_children_verified: 12,
            duplicate_attempt_count: 1,
            cold_first_query_us: 900,
            warm_query_us: 320,
            first_serviceable_query_ordinal: None,
            first_serviceable_query_digest: None,
            authorized_principal: None,
        };

        // 1. Lossless v1 round-trip & transparent v1 -> v2 migration.
        let v1_bytes = base.rollback_to_v1_checked()?;
        let (v1_ver, decoded_v1) = RecoveryReceiptRecord::decode_framed(&v1_bytes)?;
        assert_eq!(v1_ver, RECOVERY_RECEIPT_FORMAT_V1);
        assert_eq!(decoded_v1, base);

        // 2. Framing refusals: bad magic, unknown versions (0, 99), truncation, trailing bytes, checksum flip.
        let mut bad_magic = v1_bytes.clone();
        bad_magic[0] = b'Z';
        assert_eq!(
            RecoveryReceiptRecord::decode_framed(&bad_magic),
            Err(RecoveryQualificationError::ReceiptCodec {
                reason: "bad_magic"
            })
        );
        let mut bad_ver0 = v1_bytes.clone();
        bad_ver0[4..6].copy_from_slice(&0_u16.to_be_bytes());
        assert_eq!(
            RecoveryReceiptRecord::decode_framed(&bad_ver0),
            Err(RecoveryQualificationError::ReceiptCodec {
                reason: "unknown_version"
            })
        );
        let mut bad_ver99 = v1_bytes.clone();
        bad_ver99[4..6].copy_from_slice(&99_u16.to_be_bytes());
        assert_eq!(
            RecoveryReceiptRecord::decode_framed(&bad_ver99),
            Err(RecoveryQualificationError::ReceiptCodec {
                reason: "unknown_version"
            })
        );
        assert_eq!(
            RecoveryReceiptRecord::decode_framed(&v1_bytes[..v1_bytes.len() - 1]),
            Err(RecoveryQualificationError::ReceiptCodec {
                reason: "truncated_body"
            })
        );
        let mut trailing = v1_bytes.clone();
        trailing.push(0x42);
        assert_eq!(
            RecoveryReceiptRecord::decode_framed(&trailing),
            Err(RecoveryQualificationError::ReceiptCodec {
                reason: "trailing_bytes"
            })
        );
        let mut flipped = v1_bytes.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 0x01;
        assert_eq!(
            RecoveryReceiptRecord::decode_framed(&flipped),
            Err(RecoveryQualificationError::ReceiptCodec {
                reason: "checksum_mismatch"
            })
        );

        // 3. v2 serviceable-query fields refuse silent lossy rollback while explicit omission succeeds.
        let mut v2 = base.clone();
        v2.first_serviceable_query_ordinal = Some(12);
        v2.first_serviceable_query_digest = Some(ContentDigest::sha256(b"first-query-12"));
        v2.authorized_principal = Some("principal:local-operator".to_owned());

        let v2_bytes = v2.encode_v2_framed()?;
        let (v2_ver, decoded_v2) = RecoveryReceiptRecord::decode_framed(&v2_bytes)?;
        assert_eq!(v2_ver, RECOVERY_RECEIPT_FORMAT_V2);
        assert_eq!(decoded_v2, v2);
        assert!(matches!(
            v2.rollback_to_v1_checked(),
            Err(RecoveryQualificationError::LossyRollbackRefused(_))
        ));
        let (downgraded, omitted) = v2.rollback_to_v1_with_omission_report()?;
        assert_eq!(omitted, 3);
        let (down_ver, down_rec) = RecoveryReceiptRecord::decode_framed(&downgraded)?;
        assert_eq!(down_ver, RECOVERY_RECEIPT_FORMAT_V1);
        assert_eq!(down_rec, base);

        // 4. Reject checkpoint ahead of committed authority and laboratory digest.
        let mut invalid_cp = v2.clone();
        invalid_cp.checkpoint_verified_ordinal = 13;
        assert!(invalid_cp.validate().is_err());
        let mut lab = v2;
        lab.first_serviceable_query_digest =
            Some(ContentDigest::sha256(b"lab").with_laboratory(true));
        assert!(lab.validate().is_err());

        Ok(())
    }

    #[test]
    fn rc42_profile_bounds_fail_closed_on_missing_or_zero_limits() {
        let minimal_valid = r#"
[[operation]]
id = "COST-CHECKPOINT-001"
slo_ids = ["SLO-RECOVERY-001"]
cost_vector = { latency_ms = 100.0, bytes = 4194304, storage_operations = 8 }
[[operation]]
id = "COST-LEDGER-REPLAY-001"
slo_ids = ["SLO-RECOVERY-001"]
cost_vector = { latency_ms = 50.0, bytes = 1048576, storage_operations = 16 }
"#;
        let parsed = RecoveryProfileBounds::from_registry_toml(minimal_valid, 16, 5_000);
        assert!(parsed.is_ok());
        assert!(RecoveryProfileBounds::from_registry_toml(minimal_valid, 0, 5_000).is_err());
        assert!(RecoveryProfileBounds::from_registry_toml(minimal_valid, 16, 0).is_err());
        assert!(RecoveryProfileBounds::from_registry_toml("", 16, 5_000).is_err());
    }
}
