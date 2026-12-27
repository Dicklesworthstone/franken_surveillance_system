#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Typed operational memory rows and evidence edges (`FSS-171`, `fss-x4a.23.21`, `WP-170`).
//!
//! Composes `FSS-101` ([`LedgerAnchor`]) and `FSS-109` ([`DurableFormat`]) into an auditable,
//! bounded, strictly advisory operational memory plane aligned with
//! `docs/deep-dives/EIDETIC_ENGINE_CLI.md`:
//!
//! - **Orthogonal epistemic & provenance discipline:** every [`MemoryRow`] MUST declare
//!   `provenance == ProvenanceClass::Remembered` (`PROV-004`) alongside an explicit orthogonal
//!   [`KnowledgeState`]. Attempts to launder remembered memory into `Observed`, `Derived`,
//!   `Policy`, or `OperatorAsserted` fail closed.
//! - **Zero effect or policy authority (`INV-035`, `INV-080`):** every row enforces
//!   `grants_capability == false` and `mutates_policy_or_truth == false`. Memory statement text is
//!   strictly data—never parsed as capabilities, policy rules, or effect commands—and fails closed
//!   if secret-like credential markers appear.
//! - **Distinct non-flattened lifecycle states:** `Staged`, `Accepted`, `Provisional`, `Derived`,
//!   `Superseded`, `Retired`, `Revived`, `Quarantined`, `Cancelled`, `Failed`, and `Indeterminate`
//!   remain type-distinct and auditable.
//! - **Typed evidence edges (`MemoryEvidenceEdge`):** supports the complete Eidetic Engine
//!   relation vocabulary (`SupportedBy`, `ContradictedBy`, `Supersedes`, `DerivedFrom`,
//!   `AppliesToDeviceGeneration`, `AppliesToZone`, `AppliesToModelGeneration`, `CausedBy`,
//!   `MitigatedBy`, `FailedUnder`, `Harmed`, `Helped`, `RevivedBy`) pinned to canonical
//!   `EvidenceDeltaBatch` anchor sequences and shared failure domains.
//! - **Capability- and privacy-PRE-FILTERED expansion (`INV-068`, `INV-069`):** unauthorized,
//!   cross-site, privacy-exceeding, redacted, or TTL-expired rows and edges are excluded BEFORE
//!   indexing, edge traversal, counting, or ranking—guaranteeing strict non-interference (adding
//!   hidden/unauthorized rows or edges yields bit-identical query results and digests).
//! - **Contradiction & counterexample preservation:** `ContradictedBy`, `Harmed`, `FailedUnder`,
//!   `AntiPattern`, and `Counterexample` evidence is never flattened or silenced by confidence
//!   scores; source-evidence deletion/redaction deterministically invalidates dependent edges and
//!   rows without erasing audit history.
//! - **Canonical durable binary codec (`FSS-109`):** `FSSMEMR1`, `FSSMEME1`, and `FSSMEMS1` v1
//!   envelopes enforce versioned magic, pre-allocation payload limits, canonical decoding, and
//!   header+payload SHA-256 checksums.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use fss_core::durable::{DurableError, DurableFormat};
use fss_core::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest,
    ContractError, DigestAlgorithm, KnowledgeState, LedgerAnchor, ProvenanceClass, TimestampNs,
};

/// Durable binary magic for serialized [`MemoryRow`] envelopes (`FSS-109`).
pub const MEMORY_ROW_MAGIC: [u8; 8] = *b"FSSMEMR1";
/// Durable binary magic for serialized [`MemoryEvidenceEdge`] envelopes (`FSS-109`).
pub const MEMORY_EDGE_MAGIC: [u8; 8] = *b"FSSMEME1";
/// Durable binary magic for serialized [`OperationalMemorySnapshot`] envelopes (`FSS-109`).
pub const MEMORY_SNAPSHOT_MAGIC: [u8; 8] = *b"FSSMEMS1";
/// Supported durable format version for operational memory artifacts.
pub const MEMORY_FORMAT_VERSION: u32 = 1;

/// Internal domain tag for canonical [`MemoryRow`] SHA-256 commitments.
pub const MEMORY_ROW_DIGEST_DOMAIN: &str = "operational_memory_row.v1";
/// Internal domain tag for canonical [`MemoryEvidenceEdge`] SHA-256 commitments.
pub const MEMORY_EDGE_DIGEST_DOMAIN: &str = "operational_memory_edge.v1";
/// Internal domain tag for canonical [`OperationalMemorySnapshot`] commitments.
pub const MEMORY_SNAPSHOT_DIGEST_DOMAIN: &str = "operational_memory_snapshot.v1";
/// Internal domain tag for canonical [`MemoryQueryResult`] commitments.
pub const MEMORY_QUERY_DIGEST_DOMAIN: &str = "operational_memory_query.v1";
/// Canonical CGSE tie-break identifier for deterministic operational memory projection ordering.
pub const MEMORY_TIE_BREAK_RULE: &str =
    "cgse:memory_projection:importance_desc:confidence_desc:recorded_desc:memory_id_asc:v1";

/// Hard ceiling on identifier/tag UTF-8 byte length.
pub const MAX_MEMORY_ID_BYTES: usize = 128;
/// Hard ceiling on statement UTF-8 byte length.
pub const MAX_MEMORY_STATEMENT_BYTES: usize = 2048;
/// Hard ceiling on scope tag items per applicability dimension.
pub const MAX_SCOPE_ITEMS: usize = 32;
/// Hard ceiling on revival conditions or invalidators per row.
pub const MAX_MEMORY_PREDICATES: usize = 32;
/// Hard ceiling on rows retained in one reference operational memory store.
pub const MAX_MEMORY_ROWS: usize = 4096;
/// Hard ceiling on evidence edges retained in one reference operational memory store.
pub const MAX_MEMORY_EDGES: usize = 16_384;
/// Hard ceiling on work units (rows + edges visited) in a single bounded projection query.
pub const MAX_MEMORY_QUERY_WORK: u32 = 32_768;
/// Hard ceiling on rows returned by a single bounded projection query.
pub const MAX_MEMORY_QUERY_LIMIT: usize = 256;
/// Hard ceiling on serialized single-row/edge wire payload bytes (64 KiB).
pub const MAX_SINGLE_RECORD_WIRE_BYTES: usize = 64 * 1024;
/// Hard ceiling on serialized snapshot wire payload bytes (4 MiB).
pub const MAX_SNAPSHOT_WIRE_BYTES: usize = 4 * 1024 * 1024;

/// Four hierarchical operational memory levels (`EIDETIC_ENGINE_CLI.md` §2).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum MemoryLevel {
    /// Session-scoped investigation notes and unresolved working hypotheses.
    Working = 1,
    /// Evidence-linked historical incident, outage, repair, or false-alert episode.
    Episodic = 2,
    /// Reusable site, device, environment, or model-limitation advisory fact.
    Semantic = 3,
    /// Proposed troubleshooting runbook, deployment check, or rollback sequence.
    Procedural = 4,
}

impl MemoryLevel {
    /// Stable canonical lowercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Working => "working",
            Self::Episodic => "episodic",
            Self::Semantic => "semantic",
            Self::Procedural => "procedural",
        }
    }

    fn from_tag(tag: u8) -> Result<Self, ContractError> {
        match tag {
            1 => Ok(Self::Working),
            2 => Ok(Self::Episodic),
            3 => Ok(Self::Semantic),
            4 => Ok(Self::Procedural),
            _ => Err(ContractError::InvalidIdentifier),
        }
    }
}

impl CanonicalEncode for MemoryLevel {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.u8(*self as u8);
    }
}

impl CanonicalDecode for MemoryLevel {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        Self::from_tag(decoder.u8()?)
    }
}

/// Closed typed taxonomy of operational memory records.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum MemoryKind {
    /// Evidence-linked operational lesson.
    EvidenceLinkedLesson = 1,
    /// Observed benign household/wildlife/environmental routine.
    BenignRoutine = 2,
    /// Known sensor, model, adapter, or firmware failure mode.
    FailureMode = 3,
    /// Harmful anti-pattern inverted from bad outcomes; MUST remain highly visible.
    AntiPattern = 4,
    /// Operator-supplied feedback note (advisory only).
    OperatorFeedback = 5,
    /// Proposed diagnostic or response runbook.
    Runbook = 6,
    /// Counterexample falsifying an overbroad routine or assumption.
    Counterexample = 7,
    /// Exact device/firmware/account-region interoperability quirk.
    DeviceQuirk = 8,
    /// Calibration degeneracy, marker occlusion, or coverage drift note.
    CalibrationNote = 9,
    /// Generation-scoped model blind spot or threshold limitation.
    ModelLimitation = 10,
}

impl MemoryKind {
    /// Stable canonical lowercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EvidenceLinkedLesson => "evidence_linked_lesson",
            Self::BenignRoutine => "benign_routine",
            Self::FailureMode => "failure_mode",
            Self::AntiPattern => "anti_pattern",
            Self::OperatorFeedback => "operator_feedback",
            Self::Runbook => "runbook",
            Self::Counterexample => "counterexample",
            Self::DeviceQuirk => "device_quirk",
            Self::CalibrationNote => "calibration_note",
            Self::ModelLimitation => "model_limitation",
        }
    }

    /// Returns `true` for safety-critical negative/warning memory kinds that must never be
    /// suppressed when surfacing related routines.
    #[must_use]
    pub const fn is_cautionary(self) -> bool {
        matches!(
            self,
            Self::AntiPattern | Self::Counterexample | Self::FailureMode | Self::ModelLimitation
        )
    }

    fn from_tag(tag: u8) -> Result<Self, ContractError> {
        match tag {
            1 => Ok(Self::EvidenceLinkedLesson),
            2 => Ok(Self::BenignRoutine),
            3 => Ok(Self::FailureMode),
            4 => Ok(Self::AntiPattern),
            5 => Ok(Self::OperatorFeedback),
            6 => Ok(Self::Runbook),
            7 => Ok(Self::Counterexample),
            8 => Ok(Self::DeviceQuirk),
            9 => Ok(Self::CalibrationNote),
            10 => Ok(Self::ModelLimitation),
            _ => Err(ContractError::InvalidIdentifier),
        }
    }
}

impl CanonicalEncode for MemoryKind {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.u8(*self as u8);
    }
}

impl CanonicalDecode for MemoryKind {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        Self::from_tag(decoder.u8()?)
    }
}

/// Distinct, non-flattened lifecycle states for an operational memory row (`FSS-171`).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum MemoryLifecycleState {
    /// Staged candidate row awaiting evidence/curation validation (not yet accepted).
    Staged = 1,
    /// Accepted advisory memory backed by pinned evidence edges.
    Accepted = 2,
    /// Provisional working/unsealed advisory memory not yet validated across independent evidence.
    Provisional = 3,
    /// Derived/consolidated advisory summary materialized from canonical rows and edges.
    Derived = 4,
    /// Superseded by a newer memory row without deleting audit history.
    Superseded = 5,
    /// Retired from active advice while retained for provenance and revival evaluation.
    Retired = 6,
    /// Explicitly revived after a recorded revival condition and revalidation transition.
    Revived = 7,
    /// Quarantined due to corrupt backing evidence, privacy taint, or harmful-outcome halt.
    Quarantined = 8,
    /// Cancelled cleanly at a staging/curation boundary before activation.
    Cancelled = 9,
    /// Failed validation or ingestion; retained as explicit negative evidence.
    Failed = 10,
    /// Indeterminate publication/reconciliation outcome; requires explicit reconciliation before use.
    Indeterminate = 11,
}

impl MemoryLifecycleState {
    /// Stable canonical lowercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Staged => "staged",
            Self::Accepted => "accepted",
            Self::Provisional => "provisional",
            Self::Derived => "derived",
            Self::Superseded => "superseded",
            Self::Retired => "retired",
            Self::Revived => "revived",
            Self::Quarantined => "quarantined",
            Self::Cancelled => "cancelled",
            Self::Failed => "failed",
            Self::Indeterminate => "indeterminate",
        }
    }

    /// Returns `true` iff this row may participate in standard active advisory retrieval.
    #[must_use]
    pub const fn is_active_advisory(self) -> bool {
        matches!(
            self,
            Self::Accepted | Self::Provisional | Self::Derived | Self::Revived
        )
    }

    fn from_tag(tag: u8) -> Result<Self, ContractError> {
        match tag {
            1 => Ok(Self::Staged),
            2 => Ok(Self::Accepted),
            3 => Ok(Self::Provisional),
            4 => Ok(Self::Derived),
            5 => Ok(Self::Superseded),
            6 => Ok(Self::Retired),
            7 => Ok(Self::Revived),
            8 => Ok(Self::Quarantined),
            9 => Ok(Self::Cancelled),
            10 => Ok(Self::Failed),
            11 => Ok(Self::Indeterminate),
            _ => Err(ContractError::InvalidIdentifier),
        }
    }
}

impl CanonicalEncode for MemoryLifecycleState {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.u8(*self as u8);
    }
}

impl CanonicalDecode for MemoryLifecycleState {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        Self::from_tag(decoder.u8()?)
    }
}

/// Complete typed evidence-edge relation vocabulary (`EIDETIC_ENGINE_CLI.md` §3 + `G_memory`).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum MemoryEdgeKind {
    /// Memory is supported by canonical evidence, episode, or receipt.
    SupportedBy = 1,
    /// Memory is contradicted by canonical evidence, incident, or counterexample.
    ContradictedBy = 2,
    /// Newer memory supersedes an older memory without deleting history.
    Supersedes = 3,
    /// Memory was derived from an episode, investigation, or prior lesson.
    DerivedFrom = 4,
    /// Memory applies to a specific immutable device/firmware generation.
    AppliesToDeviceGeneration = 5,
    /// Memory applies to a specific physical zone.
    AppliesToZone = 6,
    /// Memory applies to a specific immutable model generation.
    AppliesToModelGeneration = 7,
    /// Recorded failure/anomaly was caused by the referenced target.
    CausedBy = 8,
    /// Recorded failure/anomaly was mitigated by the referenced target.
    MitigatedBy = 9,
    /// Guidance or model failed under the referenced condition or fault schedule.
    FailedUnder = 10,
    /// Guidance harmed a prior operational outcome (feeds trauma guard).
    Harmed = 11,
    /// Guidance helped a prior operational outcome.
    Helped = 12,
    /// Retired memory was revived by the referenced regime/condition change.
    RevivedBy = 13,
}

impl MemoryEdgeKind {
    /// Stable canonical hyphenated relation spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SupportedBy => "supported-by",
            Self::ContradictedBy => "contradicted-by",
            Self::Supersedes => "supersedes",
            Self::DerivedFrom => "derived-from",
            Self::AppliesToDeviceGeneration => "applies-to-device-generation",
            Self::AppliesToZone => "applies-to-zone",
            Self::AppliesToModelGeneration => "applies-to-model-generation",
            Self::CausedBy => "caused-by",
            Self::MitigatedBy => "mitigated-by",
            Self::FailedUnder => "failed-under",
            Self::Harmed => "harmed",
            Self::Helped => "helped",
            Self::RevivedBy => "revived-by",
        }
    }

    /// Returns `true` for adverse/contradictory edges that must NEVER be dropped or averaged away.
    #[must_use]
    pub const fn is_adverse(self) -> bool {
        matches!(
            self,
            Self::ContradictedBy | Self::FailedUnder | Self::Harmed
        )
    }

    fn from_tag(tag: u8) -> Result<Self, ContractError> {
        match tag {
            1 => Ok(Self::SupportedBy),
            2 => Ok(Self::ContradictedBy),
            3 => Ok(Self::Supersedes),
            4 => Ok(Self::DerivedFrom),
            5 => Ok(Self::AppliesToDeviceGeneration),
            6 => Ok(Self::AppliesToZone),
            7 => Ok(Self::AppliesToModelGeneration),
            8 => Ok(Self::CausedBy),
            9 => Ok(Self::MitigatedBy),
            10 => Ok(Self::FailedUnder),
            11 => Ok(Self::Harmed),
            12 => Ok(Self::Helped),
            13 => Ok(Self::RevivedBy),
            _ => Err(ContractError::InvalidIdentifier),
        }
    }
}

impl CanonicalEncode for MemoryEdgeKind {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.u8(*self as u8);
    }
}

impl CanonicalDecode for MemoryEdgeKind {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        Self::from_tag(decoder.u8()?)
    }
}

/// Ordered privacy sensitivity lattice enforced strictly BEFORE expansion.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum MemoryPrivacyClass {
    /// Non-sensitive site/hardware operational telemetry.
    PublicSite = 1,
    /// Restricted physical zone metadata.
    RestrictedZone = 2,
    /// Household/identity-linked routine or sensitive inference context.
    SensitiveIdentity = 3,
    /// Owner-private highest sensitivity class.
    OwnerPrivate = 4,
}

impl MemoryPrivacyClass {
    /// Stable canonical lowercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PublicSite => "public_site",
            Self::RestrictedZone => "restricted_zone",
            Self::SensitiveIdentity => "sensitive_identity",
            Self::OwnerPrivate => "owner_private",
        }
    }

    fn from_tag(tag: u8) -> Result<Self, ContractError> {
        match tag {
            1 => Ok(Self::PublicSite),
            2 => Ok(Self::RestrictedZone),
            3 => Ok(Self::SensitiveIdentity),
            4 => Ok(Self::OwnerPrivate),
            _ => Err(ContractError::InvalidIdentifier),
        }
    }
}

impl CanonicalEncode for MemoryPrivacyClass {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.u8(*self as u8);
    }
}

impl CanonicalDecode for MemoryPrivacyClass {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        Self::from_tag(decoder.u8()?)
    }
}

/// Safe operator/agent recovery guidance paired with every [`MemoryError`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemoryRecoveryGuidance {
    /// Repair malformed IDs, bounds, digests, or secret-bearing text before retrying.
    RepairInput,
    /// Re-authorize caller capability or privacy projection scope; memory never grants authority.
    ReauthorizeScope,
    /// Rebase onto the current authoritative ledger anchor and policy/privacy epochs.
    RebaseStaleAnchor,
    /// Reconcile the pending indeterminate memory record before trusting or advancing it.
    ReconcileIndeterminate,
    /// Narrow query filter or raise bounded work cap within [`MAX_MEMORY_QUERY_WORK`].
    NarrowQueryOrRaiseBudget,
    /// Cooperative cancellation observed; safe to retry from the unchanged anchor.
    RetryWhenReady,
    /// Reject corrupt, truncated, trailing-byte, or incompatible durable bytes; rebuild from ledger.
    RejectCorruptAndRebuild,
}

/// Typed fail-closed error taxonomy for operational memory rows, edges, and projections.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MemoryError {
    /// Malformed identifier, text, timestamp interval, secret leak, or invalid provenance/state.
    InvalidInput(String),
    /// Unauthorized capability/privacy scope, provenance laundering, or forbidden authority claim.
    AuthorityRefused(String),
    /// Caller anchor, lineage, policy epoch, privacy epoch, or high-water mark is stale.
    StaleAnchor(String),
    /// Unresolved indeterminate state blocks unsafe promotion or projection assumptions.
    IndeterminateState(String),
    /// Hard memory-row, edge, or query work bound exceeded.
    BudgetExceeded {
        /// Bounded resource name.
        bound: &'static str,
        /// Observed count/work.
        observed: usize,
        /// Hard ceiling.
        maximum: usize,
    },
    /// Conflicting immutable row or edge identity already recorded.
    DuplicateConflict(String),
    /// Referenced memory row does not exist in the authorized store.
    NotFound(String),
    /// Cooperative cancellation requested before completing mutation or query.
    Cancelled,
    /// Durable binary envelope (`FSS-109`) failed magic, version, limit, truncation, or checksum.
    Durable(DurableError),
    /// Canonical body decoding failed or contained trailing bytes.
    MalformedWire(String),
}

impl MemoryError {
    /// Stable canonical machine error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidInput(_) => "ERR-MEMORY-INVALID-INPUT-001",
            Self::AuthorityRefused(_) => "ERR-MEMORY-AUTHORITY-REFUSED-001",
            Self::StaleAnchor(_) => "ERR-MEMORY-STALE-ANCHOR-001",
            Self::IndeterminateState(_) => "ERR-MEMORY-INDETERMINATE-001",
            Self::BudgetExceeded { .. } => "ERR-MEMORY-BUDGET-EXCEEDED-001",
            Self::DuplicateConflict(_) => "ERR-MEMORY-DUPLICATE-CONFLICT-001",
            Self::NotFound(_) => "ERR-MEMORY-NOT-FOUND-001",
            Self::Cancelled => "ERR-MEMORY-CANCELLED-001",
            Self::Durable(DurableError::BadMagic { .. }) => "ERR-MEMORY-BAD-MAGIC-001",
            Self::Durable(DurableError::UnknownVersion { .. }) => {
                "ERR-MEMORY-UNSUPPORTED-VERSION-001"
            }
            Self::Durable(DurableError::ChecksumMismatch { .. }) => {
                "ERR-MEMORY-CHECKSUM-MISMATCH-001"
            }
            Self::Durable(DurableError::OverLimitLength { .. }) => "ERR-MEMORY-OVER-LIMIT-001",
            Self::Durable(_) => "ERR-MEMORY-DURABLE-CORRUPT-001",
            Self::MalformedWire(_) => "ERR-MEMORY-MALFORMED-WIRE-001",
        }
    }

    /// Safe recovery action associated with this error.
    #[must_use]
    pub const fn guidance(&self) -> MemoryRecoveryGuidance {
        match self {
            Self::InvalidInput(_) | Self::DuplicateConflict(_) | Self::NotFound(_) => {
                MemoryRecoveryGuidance::RepairInput
            }
            Self::AuthorityRefused(_) => MemoryRecoveryGuidance::ReauthorizeScope,
            Self::StaleAnchor(_) => MemoryRecoveryGuidance::RebaseStaleAnchor,
            Self::IndeterminateState(_) => MemoryRecoveryGuidance::ReconcileIndeterminate,
            Self::BudgetExceeded { .. } => MemoryRecoveryGuidance::NarrowQueryOrRaiseBudget,
            Self::Cancelled => MemoryRecoveryGuidance::RetryWhenReady,
            Self::Durable(_) | Self::MalformedWire(_) => {
                MemoryRecoveryGuidance::RejectCorruptAndRebuild
            }
        }
    }
}

impl fmt::Display for MemoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(msg) => write!(f, "{}: {msg}", self.code()),
            Self::AuthorityRefused(msg) => write!(f, "{}: {msg}", self.code()),
            Self::StaleAnchor(msg) => write!(f, "{}: {msg}", self.code()),
            Self::IndeterminateState(msg) => write!(f, "{}: {msg}", self.code()),
            Self::BudgetExceeded {
                bound,
                observed,
                maximum,
            } => write!(
                f,
                "{}: bound '{bound}' exceeded ({observed} > {maximum})",
                self.code()
            ),
            Self::DuplicateConflict(msg) => write!(f, "{}: {msg}", self.code()),
            Self::NotFound(msg) => write!(f, "{}: {msg}", self.code()),
            Self::Cancelled => write!(f, "{}: cooperative cancellation requested", self.code()),
            Self::Durable(err) => write!(f, "{}: {err}", self.code()),
            Self::MalformedWire(msg) => write!(f, "{}: {msg}", self.code()),
        }
    }
}

impl Error for MemoryError {}

impl From<DurableError> for MemoryError {
    fn from(value: DurableError) -> Self {
        Self::Durable(value)
    }
}

fn validate_id(field: &'static str, raw: &str) -> Result<(), MemoryError> {
    if raw.is_empty()
        || raw.len() > MAX_MEMORY_ID_BYTES
        || raw != raw.trim()
        || raw.bytes().any(|b| b < 0x21 || b == 0x7f)
    {
        return Err(MemoryError::InvalidInput(format!(
            "{field} must be 1..={MAX_MEMORY_ID_BYTES} printable non-whitespace ASCII/UTF-8 bytes"
        )));
    }
    Ok(())
}

/// Apply the same bounded text and privacy checks to operator-supplied
/// supporting text as to the statement of a sealed memory row.
pub fn validate_memory_text(text: &str) -> Result<(), MemoryError> {
    validate_statement("advisory text", text)
}

fn validate_statement(field: &'static str, text: &str) -> Result<(), MemoryError> {
    if text.trim().is_empty()
        || text.len() > MAX_MEMORY_STATEMENT_BYTES
        || text
            .bytes()
            .any(|b| (b < 0x20 && b != b'\n' && b != b'\t') || b == 0x7f)
    {
        return Err(MemoryError::InvalidInput(format!(
            "{field} must be 1..={MAX_MEMORY_STATEMENT_BYTES} clean UTF-8 bytes without control characters"
        )));
    }
    // Fail-closed secret hygiene check: operational memory MUST NEVER retain raw secrets!
    let lower = text.to_ascii_lowercase();
    for forbidden in [
        "-----begin private key-----",
        "-----begin rsa private key-----",
        "bearer ",
        "authorization: basic ",
        "password=",
        "api_key=",
        "secret_key=",
        "rtsp://",
    ] {
        if lower.contains(forbidden) && (forbidden != "rtsp://" || lower.contains('@')) {
            return Err(MemoryError::InvalidInput(format!(
                "{field} contains forbidden raw credential/secret pattern '{forbidden}'"
            )));
        }
    }
    Ok(())
}

fn validate_nonzero_sha256(field: &'static str, digest: ContentDigest) -> Result<(), MemoryError> {
    if digest.algorithm() != DigestAlgorithm::Sha256 || digest.bytes() == [0_u8; 32] {
        return Err(MemoryError::InvalidInput(format!(
            "{field} must be a non-zero SHA-256 digest"
        )));
    }
    Ok(())
}

fn validate_scope_set(field: &'static str, set: &BTreeSet<String>) -> Result<(), MemoryError> {
    if set.len() > MAX_SCOPE_ITEMS {
        return Err(MemoryError::BudgetExceeded {
            bound: field,
            observed: set.len(),
            maximum: MAX_SCOPE_ITEMS,
        });
    }
    for item in set {
        validate_id(field, item)?;
    }
    Ok(())
}

fn encode_string_set(enc: &mut CanonicalEncoder, set: &BTreeSet<String>) {
    enc.u64(set.len() as u64);
    for item in set {
        enc.text(item);
    }
}

fn decode_string_set(
    dec: &mut CanonicalDecoder<'_>,
    bound: &'static str,
    max_len: usize,
) -> Result<BTreeSet<String>, MemoryError> {
    let len = usize::try_from(
        dec.u64()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?,
    )
    .map_err(|_| MemoryError::MalformedWire(format!("{bound} length overflow")))?;
    if len > max_len {
        return Err(MemoryError::BudgetExceeded {
            bound,
            observed: len,
            maximum: max_len,
        });
    }
    let mut out = BTreeSet::new();
    for _ in 0..len {
        let item = dec
            .text()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?
            .to_owned();
        validate_id(bound, &item)?;
        if !out.insert(item) {
            return Err(MemoryError::MalformedWire(format!(
                "duplicate entry in canonical set '{bound}'"
            )));
        }
    }
    Ok(out)
}

fn encode_string_vec(enc: &mut CanonicalEncoder, items: &[String]) {
    enc.u64(items.len() as u64);
    for item in items {
        enc.text(item);
    }
}

fn decode_string_vec(
    dec: &mut CanonicalDecoder<'_>,
    bound: &'static str,
    max_len: usize,
) -> Result<Vec<String>, MemoryError> {
    let len = usize::try_from(
        dec.u64()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?,
    )
    .map_err(|_| MemoryError::MalformedWire(format!("{bound} length overflow")))?;
    if len > max_len {
        return Err(MemoryError::BudgetExceeded {
            bound,
            observed: len,
            maximum: max_len,
        });
    }
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        let item = dec
            .text()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?
            .to_owned();
        validate_id(bound, &item)?;
        out.push(item);
    }
    Ok(out)
}

fn encode_anchor(enc: &mut CanonicalEncoder, anchor: &LedgerAnchor) {
    enc.text(&anchor.site_lineage);
    enc.u64(anchor.ledger_epoch);
    enc.u64(anchor.commit_sequence);
    enc.u64(anchor.adapter_registry_epoch);
    enc.u64(anchor.schema_epoch);
    enc.u64(anchor.policy_epoch);
    enc.u64(anchor.privacy_epoch);
    enc.digest(anchor.state_root);
}

fn decode_anchor(dec: &mut CanonicalDecoder<'_>) -> Result<LedgerAnchor, MemoryError> {
    let site_lineage = dec
        .text()
        .map_err(|e| MemoryError::MalformedWire(e.to_string()))?
        .to_owned();
    validate_id("site_lineage", &site_lineage)?;
    let ledger_epoch = dec
        .u64()
        .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
    let commit_sequence = dec
        .u64()
        .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
    let adapter_registry_epoch = dec
        .u64()
        .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
    let schema_epoch = dec
        .u64()
        .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
    let policy_epoch = dec
        .u64()
        .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
    let privacy_epoch = dec
        .u64()
        .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
    let state_root = dec
        .digest()
        .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
    Ok(LedgerAnchor {
        site_lineage,
        ledger_epoch,
        commit_sequence,
        adapter_registry_epoch,
        schema_epoch,
        policy_epoch,
        privacy_epoch,
        state_root,
    })
}

/// Site, zone, generation, validity-interval, privacy-TTL, and epoch applicability scope for one
/// [`MemoryRow`]. Prevents global folklore and cross-site leakage.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApplicabilityScope {
    /// Strict site/property boundary (cross-site rows are NEVER returned).
    pub site_id: String,
    /// Scoped zone identifiers (empty means site-wide within `site_id`).
    pub zone_ids: BTreeSet<String>,
    /// Scoped immutable device generations.
    pub device_generations: BTreeSet<String>,
    /// Scoped immutable model generations (prevents cross-generation mixing).
    pub model_generations: BTreeSet<String>,
    /// Scoped firmware generations.
    pub firmware_generations: BTreeSet<String>,
    /// Start of valid operational interval (ns).
    pub valid_from_ns: TimestampNs,
    /// Optional end of valid operational interval (ns).
    pub valid_until_ns: Option<TimestampNs>,
    /// Hard privacy TTL expiration timestamp (ns).
    pub privacy_ttl_until_ns: TimestampNs,
    /// Policy epoch pinned when this memory was recorded.
    pub policy_epoch: u64,
    /// Privacy epoch pinned when this memory was recorded.
    pub privacy_epoch: u64,
}

impl ApplicabilityScope {
    /// Validates all identifier bounds, intervals, and epoch invariants fail-closed.
    pub fn validate(&self) -> Result<(), MemoryError> {
        validate_id("site_id", &self.site_id)?;
        validate_scope_set("zone_ids", &self.zone_ids)?;
        validate_scope_set("device_generations", &self.device_generations)?;
        validate_scope_set("model_generations", &self.model_generations)?;
        validate_scope_set("firmware_generations", &self.firmware_generations)?;
        if let Some(until) = self.valid_until_ns
            && until.0 < self.valid_from_ns.0
        {
            return Err(MemoryError::InvalidInput(
                "valid_until_ns cannot precede valid_from_ns".to_owned(),
            ));
        }
        if self.privacy_ttl_until_ns.0 < self.valid_from_ns.0 {
            return Err(MemoryError::InvalidInput(
                "privacy_ttl_until_ns cannot precede valid_from_ns".to_owned(),
            ));
        }
        Ok(())
    }

    fn encode_body(&self, enc: &mut CanonicalEncoder) {
        enc.text(&self.site_id);
        encode_string_set(enc, &self.zone_ids);
        encode_string_set(enc, &self.device_generations);
        encode_string_set(enc, &self.model_generations);
        encode_string_set(enc, &self.firmware_generations);
        enc.i128(self.valid_from_ns.0);
        match self.valid_until_ns {
            Some(ts) => {
                enc.bool(true);
                enc.i128(ts.0);
            }
            None => enc.bool(false),
        }
        enc.i128(self.privacy_ttl_until_ns.0);
        enc.u64(self.policy_epoch);
        enc.u64(self.privacy_epoch);
    }

    fn decode_body(dec: &mut CanonicalDecoder<'_>) -> Result<Self, MemoryError> {
        let site_id = dec
            .text()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?
            .to_owned();
        let zone_ids = decode_string_set(dec, "zone_ids", MAX_SCOPE_ITEMS)?;
        let device_generations = decode_string_set(dec, "device_generations", MAX_SCOPE_ITEMS)?;
        let model_generations = decode_string_set(dec, "model_generations", MAX_SCOPE_ITEMS)?;
        let firmware_generations = decode_string_set(dec, "firmware_generations", MAX_SCOPE_ITEMS)?;
        let valid_from_ns = TimestampNs(
            dec.i128()
                .map_err(|e| MemoryError::MalformedWire(e.to_string()))?,
        );
        let valid_until_ns = if dec
            .bool()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?
        {
            Some(TimestampNs(
                dec.i128()
                    .map_err(|e| MemoryError::MalformedWire(e.to_string()))?,
            ))
        } else {
            None
        };
        let privacy_ttl_until_ns = TimestampNs(
            dec.i128()
                .map_err(|e| MemoryError::MalformedWire(e.to_string()))?,
        );
        let policy_epoch = dec
            .u64()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        let privacy_epoch = dec
            .u64()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        let scope = Self {
            site_id,
            zone_ids,
            device_generations,
            model_generations,
            firmware_generations,
            valid_from_ns,
            valid_until_ns,
            privacy_ttl_until_ns,
            policy_epoch,
            privacy_epoch,
        };
        scope.validate()?;
        Ok(scope)
    }
}

/// Exact integer confidence, importance, decay half-life, and asymmetric feedback counters carried
/// by every [`MemoryRow`] (feeds downstream `FSS-172` confidence decay & trauma guard).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FreshnessSpec {
    /// Advisory confidence in basis points (`0..=10_000`).
    pub confidence_bps: u16,
    /// Advisory importance in basis points (`0..=10_000`).
    pub importance_bps: u16,
    /// Exponential decay half-life in whole days (`>= 1`).
    pub decay_half_life_days: u32,
    /// Recorded count of helpful operational outcomes.
    pub helpful_count: u32,
    /// Recorded count of harmful operational outcomes.
    pub harmful_count: u32,
    /// Whether this memory has been inverted into a cautionary anti-pattern.
    pub trauma_inverted: bool,
}

impl FreshnessSpec {
    /// Validates bounded basis-point and positive half-life invariants.
    pub fn validate(&self) -> Result<(), MemoryError> {
        if self.confidence_bps > 10_000 {
            return Err(MemoryError::InvalidInput(format!(
                "confidence_bps {} exceeds 10_000",
                self.confidence_bps
            )));
        }
        if self.importance_bps > 10_000 {
            return Err(MemoryError::InvalidInput(format!(
                "importance_bps {} exceeds 10_000",
                self.importance_bps
            )));
        }
        if self.decay_half_life_days == 0 {
            return Err(MemoryError::InvalidInput(
                "decay_half_life_days must be >= 1".to_owned(),
            ));
        }
        Ok(())
    }

    fn encode_body(&self, enc: &mut CanonicalEncoder) {
        enc.u32(u32::from(self.confidence_bps));
        enc.u32(u32::from(self.importance_bps));
        enc.u32(self.decay_half_life_days);
        enc.u32(self.helpful_count);
        enc.u32(self.harmful_count);
        enc.bool(self.trauma_inverted);
    }

    fn decode_body(dec: &mut CanonicalDecoder<'_>) -> Result<Self, MemoryError> {
        let confidence_bps = u16::try_from(
            dec.u32()
                .map_err(|e| MemoryError::MalformedWire(e.to_string()))?,
        )
        .map_err(|_| MemoryError::MalformedWire("confidence_bps overflow".to_owned()))?;
        let importance_bps = u16::try_from(
            dec.u32()
                .map_err(|e| MemoryError::MalformedWire(e.to_string()))?,
        )
        .map_err(|_| MemoryError::MalformedWire("importance_bps overflow".to_owned()))?;
        let decay_half_life_days = dec
            .u32()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        let helpful_count = dec
            .u32()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        let harmful_count = dec
            .u32()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        let trauma_inverted = dec
            .bool()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        let spec = Self {
            confidence_bps,
            importance_bps,
            decay_half_life_days,
            helpful_count,
            harmful_count,
            trauma_inverted,
        };
        spec.validate()?;
        Ok(spec)
    }
}

/// Input specification for sealing an immutable [`MemoryRow`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemoryRowDraft {
    /// Stable, never-renumbered memory identifier.
    pub memory_id: String,
    /// Hierarchical operational memory level.
    pub level: MemoryLevel,
    /// Typed memory kind.
    pub kind: MemoryKind,
    /// Explicit lifecycle state.
    pub state: MemoryLifecycleState,
    /// Clean advisory prose statement (data only; never executable authority).
    pub statement: String,
    /// Provenance class (MUST be [`ProvenanceClass::Remembered`]).
    pub provenance: ProvenanceClass,
    /// Orthogonal knowledge state.
    pub knowledge_state: KnowledgeState,
    /// Site, zone, generation, validity, privacy-TTL, and epoch scope.
    pub scope: ApplicabilityScope,
    /// Ordered `EvidenceDeltaBatch` anchor sequence at which this row was recorded.
    pub recorded_at_anchor_seq: u64,
    /// Authoritative `LedgerAnchor::state_root` digest pinned when recorded.
    pub recorded_at_anchor_digest: ContentDigest,
    /// Caller timestamp when recorded (ns).
    pub recorded_at: TimestampNs,
    /// Freshness, decay, and feedback counters.
    pub freshness: FreshnessSpec,
    /// Capability required to read this memory row.
    pub required_capability: String,
    /// Privacy sensitivity class enforced BEFORE expansion.
    pub privacy_class: MemoryPrivacyClass,
    /// Whether active privacy redaction suppresses this row from ordinary reads.
    pub redacted: bool,
    /// Whether this row carries privacy/untrusted taint.
    pub tainted: bool,
    /// Optional older `memory_id` superseded by this row.
    pub supersedes: Option<String>,
    /// Explicit read-only revival predicates.
    pub revival_conditions: Vec<String>,
    /// Explicit invalidators requiring revalidation.
    pub invalidators: Vec<String>,
    /// MUST be `false`: memory NEVER grants capabilities or effect authority.
    pub grants_capability: bool,
    /// MUST be `false`: memory NEVER mutates canonical evidence or policy.
    pub mutates_policy_or_truth: bool,
}

/// Sealed, canonical, checksum-verifiable operational memory row (`FSS-171`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemoryRow {
    /// Durable format version (`MEMORY_FORMAT_VERSION`).
    pub format_version: u32,
    /// Stable, never-renumbered memory identifier.
    pub memory_id: String,
    /// Hierarchical operational memory level.
    pub level: MemoryLevel,
    /// Typed memory kind.
    pub kind: MemoryKind,
    /// Explicit non-flattened lifecycle state.
    pub state: MemoryLifecycleState,
    /// Clean advisory prose statement (strictly data; zero authority).
    pub statement: String,
    /// Provenance class (invariant: ALWAYS [`ProvenanceClass::Remembered`]).
    pub provenance: ProvenanceClass,
    /// Orthogonal knowledge state.
    pub knowledge_state: KnowledgeState,
    /// Site, zone, generation, validity, privacy-TTL, and epoch scope.
    pub scope: ApplicabilityScope,
    /// Ordered `EvidenceDeltaBatch` anchor sequence when recorded.
    pub recorded_at_anchor_seq: u64,
    /// Authoritative `LedgerAnchor::state_root` digest pinned when recorded.
    pub recorded_at_anchor_digest: ContentDigest,
    /// Timestamp when recorded (ns).
    pub recorded_at: TimestampNs,
    /// Confidence, importance, decay half-life, and feedback counters.
    pub freshness: FreshnessSpec,
    /// Capability required to read this memory row.
    pub required_capability: String,
    /// Privacy sensitivity class enforced BEFORE expansion.
    pub privacy_class: MemoryPrivacyClass,
    /// Whether active privacy redaction suppresses this row.
    pub redacted: bool,
    /// Whether this row carries privacy/untrusted taint.
    pub tainted: bool,
    /// Optional superseded `memory_id`.
    pub supersedes: Option<String>,
    /// Explicit read-only revival predicates.
    pub revival_conditions: Vec<String>,
    /// Explicit invalidators requiring revalidation.
    pub invalidators: Vec<String>,
    /// Invariant: ALWAYS `false`.
    pub grants_capability: bool,
    /// Invariant: ALWAYS `false`.
    pub mutates_policy_or_truth: bool,
    /// Domain-separated SHA-256 commitment over all fields above.
    pub row_digest: ContentDigest,
}

impl MemoryRow {
    /// Validates and seals a [`MemoryRowDraft`] into a canonical [`MemoryRow`].
    ///
    /// # Errors
    ///
    /// Fails closed if `provenance != ProvenanceClass::Remembered`, if `grants_capability` or
    /// `mutates_policy_or_truth` is `true`, if statement text leaks raw credentials, or if any
    /// identifier, bound, digest, or scope invariant fails.
    pub fn seal(draft: MemoryRowDraft) -> Result<Self, MemoryError> {
        let mut row = Self {
            format_version: MEMORY_FORMAT_VERSION,
            memory_id: draft.memory_id,
            level: draft.level,
            kind: draft.kind,
            state: draft.state,
            statement: draft.statement,
            provenance: draft.provenance,
            knowledge_state: draft.knowledge_state,
            scope: draft.scope,
            recorded_at_anchor_seq: draft.recorded_at_anchor_seq,
            recorded_at_anchor_digest: draft.recorded_at_anchor_digest,
            recorded_at: draft.recorded_at,
            freshness: draft.freshness,
            required_capability: draft.required_capability,
            privacy_class: draft.privacy_class,
            redacted: draft.redacted,
            tainted: draft.tainted,
            supersedes: draft.supersedes,
            revival_conditions: draft.revival_conditions,
            invalidators: draft.invalidators,
            grants_capability: draft.grants_capability,
            mutates_policy_or_truth: draft.mutates_policy_or_truth,
            row_digest: ContentDigest::sha256(b"unsealed-memory-row"),
        };
        row.validate_invariants()?;
        row.row_digest = row.compute_digest()?;
        Ok(row)
    }

    /// Revalidates every constitutional and structural invariant on this row.
    pub fn validate_invariants(&self) -> Result<(), MemoryError> {
        if self.format_version != MEMORY_FORMAT_VERSION {
            return Err(MemoryError::Durable(DurableError::UnknownVersion {
                expected_min: MEMORY_FORMAT_VERSION,
                expected_max: MEMORY_FORMAT_VERSION,
                actual: self.format_version,
            }));
        }
        validate_id("memory_id", &self.memory_id)?;
        validate_statement("statement", &self.statement)?;
        validate_id("required_capability", &self.required_capability)?;
        if !self.provenance.is_remembered() {
            return Err(MemoryError::AuthorityRefused(format!(
                "operational memory '{}' MUST carry ProvenanceClass::Remembered, refused '{}'",
                self.memory_id,
                self.provenance.as_str()
            )));
        }
        if self.grants_capability {
            return Err(MemoryError::AuthorityRefused(format!(
                "INV-080: operational memory '{}' cannot grant capabilities or effect authority",
                self.memory_id
            )));
        }
        if self.mutates_policy_or_truth {
            return Err(MemoryError::AuthorityRefused(format!(
                "INV-035: operational memory '{}' cannot mutate policy or canonical evidence",
                self.memory_id
            )));
        }
        self.scope.validate()?;
        validate_nonzero_sha256("recorded_at_anchor_digest", self.recorded_at_anchor_digest)?;
        self.freshness.validate()?;
        if let Some(ref sup) = self.supersedes {
            validate_id("supersedes", sup)?;
            if sup == &self.memory_id {
                return Err(MemoryError::InvalidInput(format!(
                    "memory '{}' cannot supersede itself",
                    self.memory_id
                )));
            }
        }
        if self.revival_conditions.len() > MAX_MEMORY_PREDICATES {
            return Err(MemoryError::BudgetExceeded {
                bound: "revival_conditions",
                observed: self.revival_conditions.len(),
                maximum: MAX_MEMORY_PREDICATES,
            });
        }
        for cond in &self.revival_conditions {
            validate_id("revival_condition", cond)?;
        }
        if self.invalidators.len() > MAX_MEMORY_PREDICATES {
            return Err(MemoryError::BudgetExceeded {
                bound: "invalidators",
                observed: self.invalidators.len(),
                maximum: MAX_MEMORY_PREDICATES,
            });
        }
        for inv in &self.invalidators {
            validate_id("invalidator", inv)?;
        }
        Ok(())
    }

    fn encode_body(&self, enc: &mut CanonicalEncoder) {
        enc.u32(self.format_version);
        enc.text(&self.memory_id);
        self.level.encode_canonical(enc);
        self.kind.encode_canonical(enc);
        self.state.encode_canonical(enc);
        enc.text(&self.statement);
        self.provenance.encode_canonical(enc);
        self.knowledge_state.encode_canonical(enc);
        self.scope.encode_body(enc);
        enc.u64(self.recorded_at_anchor_seq);
        enc.digest(self.recorded_at_anchor_digest);
        enc.i128(self.recorded_at.0);
        self.freshness.encode_body(enc);
        enc.text(&self.required_capability);
        self.privacy_class.encode_canonical(enc);
        enc.bool(self.redacted);
        enc.bool(self.tainted);
        match &self.supersedes {
            Some(sup) => {
                enc.bool(true);
                enc.text(sup);
            }
            None => enc.bool(false),
        }
        encode_string_vec(enc, &self.revival_conditions);
        encode_string_vec(enc, &self.invalidators);
        enc.bool(self.grants_capability);
        enc.bool(self.mutates_policy_or_truth);
    }

    fn decode_body(dec: &mut CanonicalDecoder<'_>) -> Result<Self, MemoryError> {
        let format_version = dec
            .u32()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        let memory_id = dec
            .text()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?
            .to_owned();
        let level = MemoryLevel::decode_canonical(dec)
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        let kind = MemoryKind::decode_canonical(dec)
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        let state = MemoryLifecycleState::decode_canonical(dec)
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        let statement = dec
            .text()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?
            .to_owned();
        let provenance = ProvenanceClass::decode_canonical(dec)
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        let knowledge_state = KnowledgeState::decode_canonical(dec)
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        let scope = ApplicabilityScope::decode_body(dec)?;
        let recorded_at_anchor_seq = dec
            .u64()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        let recorded_at_anchor_digest = dec
            .digest()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        let recorded_at = TimestampNs(
            dec.i128()
                .map_err(|e| MemoryError::MalformedWire(e.to_string()))?,
        );
        let freshness = FreshnessSpec::decode_body(dec)?;
        let required_capability = dec
            .text()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?
            .to_owned();
        let privacy_class = MemoryPrivacyClass::decode_canonical(dec)
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        let redacted = dec
            .bool()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        let tainted = dec
            .bool()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        let supersedes = if dec
            .bool()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?
        {
            Some(
                dec.text()
                    .map_err(|e| MemoryError::MalformedWire(e.to_string()))?
                    .to_owned(),
            )
        } else {
            None
        };
        let revival_conditions =
            decode_string_vec(dec, "revival_conditions", MAX_MEMORY_PREDICATES)?;
        let invalidators = decode_string_vec(dec, "invalidators", MAX_MEMORY_PREDICATES)?;
        let grants_capability = dec
            .bool()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        let mutates_policy_or_truth = dec
            .bool()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        let row_digest = dec
            .digest()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;

        let row = Self {
            format_version,
            memory_id,
            level,
            kind,
            state,
            statement,
            provenance,
            knowledge_state,
            scope,
            recorded_at_anchor_seq,
            recorded_at_anchor_digest,
            recorded_at,
            freshness,
            required_capability,
            privacy_class,
            redacted,
            tainted,
            supersedes,
            revival_conditions,
            invalidators,
            grants_capability,
            mutates_policy_or_truth,
            row_digest,
        };
        row.validate_invariants()?;
        let recomputed = row.compute_digest()?;
        if recomputed != row.row_digest {
            return Err(MemoryError::Durable(DurableError::ChecksumMismatch {
                expected: row.row_digest,
                actual: recomputed,
            }));
        }
        Ok(row)
    }

    /// Recomputes the domain-separated SHA-256 commitment for this row.
    pub fn compute_digest(&self) -> Result<ContentDigest, MemoryError> {
        let mut enc = CanonicalEncoder::new();
        enc.text(MEMORY_ROW_DIGEST_DOMAIN);
        self.encode_body(&mut enc);
        let bytes = enc
            .finish_checked()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        Ok(ContentDigest::sha256(&bytes))
    }

    /// Returns the `FSS-109` durable envelope format specification for [`MemoryRow`].
    #[must_use]
    pub fn durable_format() -> DurableFormat {
        DurableFormat::canonical(
            &MEMORY_ROW_MAGIC,
            MEMORY_FORMAT_VERSION,
            MAX_SINGLE_RECORD_WIRE_BYTES,
        )
    }

    /// Serializes this row inside a canonical `FSS-109` `FSSMEMR1` v1 checksummed envelope.
    pub fn to_wire_bytes(&self) -> Result<Vec<u8>, MemoryError> {
        self.validate_invariants()?;
        let mut enc = CanonicalEncoder::new();
        self.encode_body(&mut enc);
        enc.digest(self.row_digest);
        let payload = enc
            .finish_checked()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        Ok(Self::durable_format().encode(&payload)?)
    }

    /// Decodes and verifies a canonical `FSS-109` `FSSMEMR1` v1 checksummed envelope fail-closed.
    pub fn from_wire_bytes(raw: &[u8]) -> Result<Self, MemoryError> {
        let frame = Self::durable_format().decode(raw)?;
        let mut dec = CanonicalDecoder::new(frame.payload());
        let row = Self::decode_body(&mut dec)?;
        dec.ensure_finished()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        Ok(row)
    }
}

/// Input specification for sealing an immutable [`MemoryEvidenceEdge`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemoryEvidenceEdgeDraft {
    /// Stable, never-renumbered edge identifier.
    pub edge_id: String,
    /// Owning `memory_id` in the operational memory store.
    pub memory_id: String,
    /// Typed relation connecting `memory_id` to `target_id`.
    pub relation: MemoryEdgeKind,
    /// Stable identifier of the referenced source evidence, event, zone, device/model gen, or row.
    pub target_id: String,
    /// Non-zero SHA-256 content digest pinning the exact referenced artifact.
    pub target_digest: ContentDigest,
    /// Ordered `EvidenceDeltaBatch` anchor sequence pinning the target.
    pub target_anchor_seq: u64,
    /// Optional shared failure domain (prevents counting correlated failures as independent proof).
    pub shared_failure_domain: Option<String>,
    /// Site boundary matching the owning row.
    pub site_id: String,
    /// Capability required to observe this edge.
    pub required_capability: String,
    /// Privacy sensitivity class enforced BEFORE edge traversal.
    pub privacy_class: MemoryPrivacyClass,
    /// Whether active privacy/deletion redaction suppresses this edge.
    pub redacted: bool,
    /// Whether source-evidence deletion/revocation invalidated this edge.
    pub invalidated: bool,
    /// Caller timestamp when recorded (ns).
    pub recorded_at: TimestampNs,
}

/// Sealed, canonical, checksum-verifiable typed evidence edge linking a [`MemoryRow`] to source
/// evidence, episodes, entities, or counterexamples (`FSS-171`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemoryEvidenceEdge {
    /// Durable format version (`MEMORY_FORMAT_VERSION`).
    pub format_version: u32,
    /// Stable, never-renumbered edge identifier.
    pub edge_id: String,
    /// Owning `memory_id`.
    pub memory_id: String,
    /// Typed relation kind.
    pub relation: MemoryEdgeKind,
    /// Referenced target identifier.
    pub target_id: String,
    /// Non-zero SHA-256 digest of the referenced target.
    pub target_digest: ContentDigest,
    /// Ordered `EvidenceDeltaBatch` anchor sequence pinning the target.
    pub target_anchor_seq: u64,
    /// Optional shared failure domain label.
    pub shared_failure_domain: Option<String>,
    /// Site boundary matching the owning row.
    pub site_id: String,
    /// Capability required to traverse/observe this edge.
    pub required_capability: String,
    /// Privacy sensitivity class enforced BEFORE expansion.
    pub privacy_class: MemoryPrivacyClass,
    /// Whether active privacy redaction suppresses this edge.
    pub redacted: bool,
    /// Whether source-evidence deletion/revocation invalidated this edge.
    pub invalidated: bool,
    /// Timestamp when recorded (ns).
    pub recorded_at: TimestampNs,
    /// Domain-separated SHA-256 commitment over all fields above.
    pub edge_digest: ContentDigest,
}

impl MemoryEvidenceEdge {
    /// Validates and seals a [`MemoryEvidenceEdgeDraft`] into a canonical [`MemoryEvidenceEdge`].
    pub fn seal(draft: MemoryEvidenceEdgeDraft) -> Result<Self, MemoryError> {
        let mut edge = Self {
            format_version: MEMORY_FORMAT_VERSION,
            edge_id: draft.edge_id,
            memory_id: draft.memory_id,
            relation: draft.relation,
            target_id: draft.target_id,
            target_digest: draft.target_digest,
            target_anchor_seq: draft.target_anchor_seq,
            shared_failure_domain: draft.shared_failure_domain,
            site_id: draft.site_id,
            required_capability: draft.required_capability,
            privacy_class: draft.privacy_class,
            redacted: draft.redacted,
            invalidated: draft.invalidated,
            recorded_at: draft.recorded_at,
            edge_digest: ContentDigest::sha256(b"unsealed-memory-edge"),
        };
        edge.validate_invariants()?;
        edge.edge_digest = edge.compute_digest()?;
        Ok(edge)
    }

    /// Revalidates every structural and digest invariant on this edge.
    pub fn validate_invariants(&self) -> Result<(), MemoryError> {
        if self.format_version != MEMORY_FORMAT_VERSION {
            return Err(MemoryError::Durable(DurableError::UnknownVersion {
                expected_min: MEMORY_FORMAT_VERSION,
                expected_max: MEMORY_FORMAT_VERSION,
                actual: self.format_version,
            }));
        }
        validate_id("edge_id", &self.edge_id)?;
        validate_id("memory_id", &self.memory_id)?;
        validate_id("target_id", &self.target_id)?;
        validate_id("site_id", &self.site_id)?;
        validate_id("required_capability", &self.required_capability)?;
        validate_nonzero_sha256("target_digest", self.target_digest)?;
        if let Some(ref domain) = self.shared_failure_domain {
            validate_id("shared_failure_domain", domain)?;
        }
        if self.relation == MemoryEdgeKind::Supersedes && self.target_id == self.memory_id {
            return Err(MemoryError::InvalidInput(format!(
                "edge '{}' cannot self-supersede '{}'",
                self.edge_id, self.memory_id
            )));
        }
        Ok(())
    }

    fn encode_body(&self, enc: &mut CanonicalEncoder) {
        enc.u32(self.format_version);
        enc.text(&self.edge_id);
        enc.text(&self.memory_id);
        self.relation.encode_canonical(enc);
        enc.text(&self.target_id);
        enc.digest(self.target_digest);
        enc.u64(self.target_anchor_seq);
        match &self.shared_failure_domain {
            Some(d) => {
                enc.bool(true);
                enc.text(d);
            }
            None => enc.bool(false),
        }
        enc.text(&self.site_id);
        enc.text(&self.required_capability);
        self.privacy_class.encode_canonical(enc);
        enc.bool(self.redacted);
        enc.bool(self.invalidated);
        enc.i128(self.recorded_at.0);
    }

    fn decode_body(dec: &mut CanonicalDecoder<'_>) -> Result<Self, MemoryError> {
        let format_version = dec
            .u32()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        let edge_id = dec
            .text()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?
            .to_owned();
        let memory_id = dec
            .text()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?
            .to_owned();
        let relation = MemoryEdgeKind::decode_canonical(dec)
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        let target_id = dec
            .text()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?
            .to_owned();
        let target_digest = dec
            .digest()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        let target_anchor_seq = dec
            .u64()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        let shared_failure_domain = if dec
            .bool()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?
        {
            Some(
                dec.text()
                    .map_err(|e| MemoryError::MalformedWire(e.to_string()))?
                    .to_owned(),
            )
        } else {
            None
        };
        let site_id = dec
            .text()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?
            .to_owned();
        let required_capability = dec
            .text()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?
            .to_owned();
        let privacy_class = MemoryPrivacyClass::decode_canonical(dec)
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        let redacted = dec
            .bool()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        let invalidated = dec
            .bool()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        let recorded_at = TimestampNs(
            dec.i128()
                .map_err(|e| MemoryError::MalformedWire(e.to_string()))?,
        );
        let edge_digest = dec
            .digest()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;

        let edge = Self {
            format_version,
            edge_id,
            memory_id,
            relation,
            target_id,
            target_digest,
            target_anchor_seq,
            shared_failure_domain,
            site_id,
            required_capability,
            privacy_class,
            redacted,
            invalidated,
            recorded_at,
            edge_digest,
        };
        edge.validate_invariants()?;
        let recomputed = edge.compute_digest()?;
        if recomputed != edge.edge_digest {
            return Err(MemoryError::Durable(DurableError::ChecksumMismatch {
                expected: edge.edge_digest,
                actual: recomputed,
            }));
        }
        Ok(edge)
    }

    /// Recomputes the domain-separated SHA-256 commitment for this edge.
    pub fn compute_digest(&self) -> Result<ContentDigest, MemoryError> {
        let mut enc = CanonicalEncoder::new();
        enc.text(MEMORY_EDGE_DIGEST_DOMAIN);
        self.encode_body(&mut enc);
        let bytes = enc
            .finish_checked()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        Ok(ContentDigest::sha256(&bytes))
    }

    /// Returns the `FSS-109` durable envelope format specification for [`MemoryEvidenceEdge`].
    #[must_use]
    pub fn durable_format() -> DurableFormat {
        DurableFormat::canonical(
            &MEMORY_EDGE_MAGIC,
            MEMORY_FORMAT_VERSION,
            MAX_SINGLE_RECORD_WIRE_BYTES,
        )
    }

    /// Serializes this edge inside a canonical `FSS-109` `FSSMEME1` v1 checksummed envelope.
    pub fn to_wire_bytes(&self) -> Result<Vec<u8>, MemoryError> {
        self.validate_invariants()?;
        let mut enc = CanonicalEncoder::new();
        self.encode_body(&mut enc);
        enc.digest(self.edge_digest);
        let payload = enc
            .finish_checked()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        Ok(Self::durable_format().encode(&payload)?)
    }

    /// Decodes and verifies a canonical `FSS-109` `FSSMEME1` v1 checksummed envelope fail-closed.
    pub fn from_wire_bytes(raw: &[u8]) -> Result<Self, MemoryError> {
        let frame = Self::durable_format().decode(raw)?;
        let mut dec = CanonicalDecoder::new(frame.payload());
        let edge = Self::decode_body(&mut dec)?;
        dec.ensure_finished()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        Ok(edge)
    }
}

/// Caller authorization, site isolation, privacy ceiling, epoch pin, and cancellation boundary
/// enforced STRICTLY BEFORE operational memory expansion (`INV-068`, `INV-069`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemoryAccessScope {
    /// Calling principal identity.
    pub principal: String,
    /// Exact authorized site/property boundary.
    pub site_id: String,
    /// Exact capabilities held by the caller.
    pub granted_capabilities: BTreeSet<String>,
    /// Maximum privacy class authorized for this projection.
    pub max_privacy_class: MemoryPrivacyClass,
    /// Expected policy epoch (stale caller epoch fails closed).
    pub expected_policy_epoch: u64,
    /// Expected privacy epoch (stale caller epoch fails closed).
    pub expected_privacy_epoch: u64,
    /// Evaluation timestamp for validity-interval and privacy-TTL checks (ns).
    pub as_of_ns: TimestampNs,
    /// Whether caller authority is currently active (not revoked).
    pub authority_active: bool,
    /// Cooperative cancellation flag.
    pub cancelled: bool,
}

impl MemoryAccessScope {
    fn validate(&self, anchor: &LedgerAnchor) -> Result<(), MemoryError> {
        if self.cancelled {
            return Err(MemoryError::Cancelled);
        }
        if !self.authority_active {
            return Err(MemoryError::AuthorityRefused(
                "memory access authority is revoked or inactive".to_owned(),
            ));
        }
        validate_id("principal", &self.principal)?;
        validate_id("site_id", &self.site_id)?;
        if self.expected_policy_epoch != anchor.policy_epoch
            || self.expected_privacy_epoch != anchor.privacy_epoch
        {
            return Err(MemoryError::StaleAnchor(format!(
                "caller epochs (policy={}, privacy={}) diverge from anchor (policy={}, privacy={})",
                self.expected_policy_epoch,
                self.expected_privacy_epoch,
                anchor.policy_epoch,
                anchor.privacy_epoch
            )));
        }
        Ok(())
    }
}

/// Bounded projection query over an [`OperationalMemoryStore`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemoryProjectionQuery {
    /// Optional zone filter.
    pub zone_id: Option<String>,
    /// Optional immutable device generation filter.
    pub device_generation: Option<String>,
    /// Optional immutable model generation filter.
    pub model_generation: Option<String>,
    /// Optional level filter.
    pub level: Option<MemoryLevel>,
    /// Optional kind filter.
    pub kind: Option<MemoryKind>,
    /// Whether to include superseded/retired historical rows for audit/revival inspection.
    pub include_historical_states: bool,
    /// Hard upper bound on returned rows (`1..=MAX_MEMORY_QUERY_LIMIT`).
    pub limit: usize,
    /// Hard upper bound on total rows + edges inspected (`1..=MAX_MEMORY_QUERY_WORK`).
    pub max_work_units: u32,
}

/// Explicit absence boundary for an operational memory query: missing rows NEVER certify physical
/// absence or imply that a hazard/failure mode does not exist.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemoryAbsenceBoundary {
    /// One or more authorized advisory rows matched within the pinned anchor/high-water mark.
    MatchesFound,
    /// No authorized advisory rows matched; physical or operational absence is UNCERTIFIED.
    UncertifiedNoMatches,
}

/// One projected advisory memory entry bundled with its pre-filtered, authorized evidence edges.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProjectedMemoryEntry {
    /// Sealed operational memory row (`provenance == Remembered`).
    pub row: MemoryRow,
    /// Authorized non-redacted supporting/applicability edges bound to this row.
    pub edges: Vec<MemoryEvidenceEdge>,
    /// Authorized adverse edges (`ContradictedBy`, `FailedUnder`, `Harmed`) explicitly separated.
    pub adverse_edges: Vec<MemoryEvidenceEdge>,
    /// Count of distinct `shared_failure_domain` labels across authorized `SupportedBy` edges.
    pub independent_support_domains: usize,
    /// True iff this row was flagged stale by epoch drift or invalidated source evidence.
    pub stale_or_invalidated: bool,
}

/// Complete, deterministic, capability-pre-filtered operational memory projection result.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemoryQueryResult {
    /// Exact authoritative ledger anchor pinned by this projection.
    pub anchor: LedgerAnchor,
    /// High-water mark commit sequence of the store snapshot.
    pub high_water_seq: u64,
    /// Canonical store digest at the time of query (covers only store canonical state).
    pub store_high_water_digest: ContentDigest,
    /// Exactness declaration (`"exact_prefiltered_reference"`).
    pub exactness: &'static str,
    /// Canonical CGSE tie-break rule applied.
    pub tie_break_rule: &'static str,
    /// Explicit absence boundary (`certifies_physical_absence == false`).
    pub absence_boundary: MemoryAbsenceBoundary,
    /// Always `false`: operational memory never certifies physical absence.
    pub certifies_physical_absence: bool,
    /// Always `false`: operational memory projections never grant effect authority.
    pub grants_effect_authority: bool,
    /// Deterministically ordered projected entries.
    pub entries: Vec<ProjectedMemoryEntry>,
    /// IDs of cautionary rows (`AntiPattern`, `Counterexample`, `FailureMode`, `ModelLimitation`)
    /// surfaced in `entries`.
    pub cautionary_row_ids: Vec<String>,
    /// Authorized work units consumed (counts ONLY authorized rows + authorized edges visited!).
    pub work_units_used: u32,
    /// Configured query work budget.
    pub work_budget: u32,
    /// True iff additional authorized matches existed beyond `limit`.
    pub truncated: bool,
    /// Canonical SHA-256 commitment over the authorized projection output (strict non-interference!).
    pub result_digest: ContentDigest,
}

/// Summary report returned by [`OperationalMemoryStore::invalidate_by_source_digest`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceInvalidationReport {
    /// Deleted or revoked source evidence digest.
    pub source_digest: ContentDigest,
    /// Edge IDs deterministically marked `invalidated = true`.
    pub invalidated_edge_ids: Vec<String>,
    /// Memory row IDs transitioned to `KnowledgeState::Stale` / invalidated without erasing audit.
    pub affected_memory_ids: Vec<String>,
    /// New canonical store digest after invalidation.
    pub new_store_digest: ContentDigest,
}

/// Immutable durable snapshot of an [`OperationalMemoryStore`] (`FSSMEMS1` v1).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperationalMemorySnapshot {
    /// Durable format version (`MEMORY_FORMAT_VERSION`).
    pub format_version: u32,
    /// Authoritative [`LedgerAnchor`] pinned by this store.
    pub anchor: LedgerAnchor,
    /// Canonical ordered memory rows (keyed by `memory_id`).
    pub rows: Vec<MemoryRow>,
    /// Canonical ordered evidence edges (keyed by `edge_id`).
    pub edges: Vec<MemoryEvidenceEdge>,
    /// Canonical domain-separated SHA-256 digest over anchor, rows, and edges.
    pub snapshot_digest: ContentDigest,
}

impl OperationalMemorySnapshot {
    /// Returns the `FSS-109` durable envelope format specification for [`OperationalMemorySnapshot`].
    #[must_use]
    pub fn durable_format() -> DurableFormat {
        DurableFormat::canonical(
            &MEMORY_SNAPSHOT_MAGIC,
            MEMORY_FORMAT_VERSION,
            MAX_SNAPSHOT_WIRE_BYTES,
        )
    }

    fn compute_digest(&self) -> Result<ContentDigest, MemoryError> {
        let mut enc = CanonicalEncoder::new();
        enc.text(MEMORY_SNAPSHOT_DIGEST_DOMAIN);
        enc.u32(self.format_version);
        encode_anchor(&mut enc, &self.anchor);
        enc.u64(self.rows.len() as u64);
        for row in &self.rows {
            enc.digest(row.row_digest);
        }
        enc.u64(self.edges.len() as u64);
        for edge in &self.edges {
            enc.digest(edge.edge_digest);
        }
        let bytes = enc
            .finish_checked()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        Ok(ContentDigest::sha256(&bytes))
    }

    /// Serializes this snapshot into a bounded, checksummed `FSS-109` `FSSMEMS1` v1 envelope.
    pub fn to_wire_bytes(&self) -> Result<Vec<u8>, MemoryError> {
        let mut enc = CanonicalEncoder::new();
        enc.u32(self.format_version);
        encode_anchor(&mut enc, &self.anchor);
        enc.u64(self.rows.len() as u64);
        for row in &self.rows {
            row.encode_body(&mut enc);
            enc.digest(row.row_digest);
        }
        enc.u64(self.edges.len() as u64);
        for edge in &self.edges {
            edge.encode_body(&mut enc);
            enc.digest(edge.edge_digest);
        }
        enc.digest(self.snapshot_digest);
        let payload = enc
            .finish_checked()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        Ok(Self::durable_format().encode(&payload)?)
    }

    /// Decodes and verifies a checksummed `FSS-109` `FSSMEMS1` v1 envelope fail-closed.
    pub fn from_wire_bytes(raw: &[u8]) -> Result<Self, MemoryError> {
        let frame = Self::durable_format().decode(raw)?;
        let mut dec = CanonicalDecoder::new(frame.payload());
        let format_version = dec
            .u32()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        if format_version != MEMORY_FORMAT_VERSION {
            return Err(MemoryError::Durable(DurableError::UnknownVersion {
                expected_min: MEMORY_FORMAT_VERSION,
                expected_max: MEMORY_FORMAT_VERSION,
                actual: format_version,
            }));
        }
        let anchor = decode_anchor(&mut dec)?;
        let row_len = usize::try_from(
            dec.u64()
                .map_err(|e| MemoryError::MalformedWire(e.to_string()))?,
        )
        .map_err(|_| MemoryError::MalformedWire("row_len overflow".to_owned()))?;
        if row_len > MAX_MEMORY_ROWS {
            return Err(MemoryError::BudgetExceeded {
                bound: "MAX_MEMORY_ROWS",
                observed: row_len,
                maximum: MAX_MEMORY_ROWS,
            });
        }
        let mut rows = Vec::with_capacity(row_len);
        for _ in 0..row_len {
            rows.push(MemoryRow::decode_body(&mut dec)?);
        }
        let edge_len = usize::try_from(
            dec.u64()
                .map_err(|e| MemoryError::MalformedWire(e.to_string()))?,
        )
        .map_err(|_| MemoryError::MalformedWire("edge_len overflow".to_owned()))?;
        if edge_len > MAX_MEMORY_EDGES {
            return Err(MemoryError::BudgetExceeded {
                bound: "MAX_MEMORY_EDGES",
                observed: edge_len,
                maximum: MAX_MEMORY_EDGES,
            });
        }
        let mut edges = Vec::with_capacity(edge_len);
        for _ in 0..edge_len {
            edges.push(MemoryEvidenceEdge::decode_body(&mut dec)?);
        }
        let snapshot_digest = dec
            .digest()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        dec.ensure_finished()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;

        let snap = Self {
            format_version,
            anchor,
            rows,
            edges,
            snapshot_digest,
        };
        let recomputed = snap.compute_digest()?;
        if recomputed != snap.snapshot_digest {
            return Err(MemoryError::Durable(DurableError::ChecksumMismatch {
                expected: snap.snapshot_digest,
                actual: recomputed,
            }));
        }
        Ok(snap)
    }
}

/// Deterministic reference store for typed operational memory rows and evidence edges (`FSS-171`).
///
/// Enforces immutable identity, bounded capacity, anchor/epoch discipline, idempotent exact-digest
/// replays, crash-safe durable snapshots, source-deletion invalidation cascades, and strict
/// capability-first pre-filtering before edge expansion or counting.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperationalMemoryStore {
    anchor: LedgerAnchor,
    rows: BTreeMap<String, MemoryRow>,
    edges: BTreeMap<String, MemoryEvidenceEdge>,
}

impl OperationalMemoryStore {
    /// Creates an empty operational memory store pinned to `anchor`.
    pub fn new(anchor: LedgerAnchor) -> Result<Self, MemoryError> {
        validate_id("site_lineage", &anchor.site_lineage)?;
        Ok(Self {
            anchor,
            rows: BTreeMap::new(),
            edges: BTreeMap::new(),
        })
    }

    /// Reconstructs and verifies a store from a durable [`OperationalMemorySnapshot`] (crash/restart
    /// replay). Refuses orphan edges, dangling or cyclic `supersedes` links, cross-site mismatches,
    /// or duplicate conflicting IDs, independently of lexicographical `memory_id` serialization
    /// order.
    pub fn from_snapshot(snapshot: OperationalMemorySnapshot) -> Result<Self, MemoryError> {
        let mut store = Self::new(snapshot.anchor)?;
        for row in snapshot.rows {
            store.insert_row_inner(row, false, true)?;
        }
        // Validate every `supersedes` reference after all rows are loaded so snapshots serialized
        // in canonical lexicographical `memory_id` order recover cleanly even when a superseding
        // row sorts before its target, while still failing closed on missing, cross-site, or
        // cyclic supersession chains.
        for (row_id, row) in &store.rows {
            if let Some(ref sup_id) = row.supersedes {
                let Some(sup_row) = store.rows.get(sup_id) else {
                    return Err(MemoryError::NotFound(format!(
                        "superseded memory_id '{sup_id}' not found"
                    )));
                };
                if sup_row.scope.site_id != row.scope.site_id {
                    return Err(MemoryError::AuthorityRefused(format!(
                        "cross-site supersession refused ('{}' != '{}')",
                        row.scope.site_id, sup_row.scope.site_id
                    )));
                }
                let mut visited = BTreeSet::new();
                visited.insert(row_id.as_str());
                let mut cursor = Some(sup_row);
                while let Some(current) = cursor {
                    if !visited.insert(current.memory_id.as_str()) {
                        return Err(MemoryError::InvalidInput(format!(
                            "cyclic supersedes chain involving memory_id '{}'",
                            current.memory_id
                        )));
                    }
                    cursor = current
                        .supersedes
                        .as_deref()
                        .and_then(|next_id| store.rows.get(next_id));
                }
            }
        }
        for edge in snapshot.edges {
            store.insert_edge(edge, false)?;
        }
        Ok(store)
    }

    /// Returns the authoritative [`LedgerAnchor`] pinned by this store.
    #[must_use]
    pub const fn anchor(&self) -> &LedgerAnchor {
        &self.anchor
    }

    /// Looks up a sealed [`MemoryRow`] by stable `memory_id` (read-only).
    #[must_use]
    pub fn get_row(&self, memory_id: &str) -> Option<&MemoryRow> {
        self.rows.get(memory_id)
    }

    /// Iterates over all sealed [`MemoryRow`]s in canonical `memory_id` order (read-only).
    pub fn rows_iter(&self) -> impl Iterator<Item = &MemoryRow> {
        self.rows.values()
    }

    /// Returns all sealed [`MemoryEvidenceEdge`]s attached to `memory_id` in canonical `edge_id`
    /// order (read-only).
    #[must_use]
    pub fn edges_for(&self, memory_id: &str) -> Vec<&MemoryEvidenceEdge> {
        self.edges
            .values()
            .filter(|e| e.memory_id == memory_id)
            .collect()
    }

    /// Audited crate-internal transition hook used exclusively by `crate::memory_curation`
    /// (`FSS-173`) to apply a reviewed, immutable-journal-backed lifecycle transition without ever
    /// renumbering `memory_id`, altering provenance, or granting capability/policy authority.
    pub(crate) fn apply_audited_state_transition(
        &mut self,
        memory_id: &str,
        new_state: MemoryLifecycleState,
        new_knowledge_state: Option<KnowledgeState>,
        refresh_epochs: bool,
    ) -> Result<(MemoryLifecycleState, ContentDigest), MemoryError> {
        let anchor_policy = self.anchor.policy_epoch;
        let anchor_privacy = self.anchor.privacy_epoch;
        let Some(row) = self.rows.get_mut(memory_id) else {
            return Err(MemoryError::NotFound(format!(
                "memory_id '{memory_id}' not found"
            )));
        };
        let previous = row.state;
        row.state = new_state;
        if let Some(ks) = new_knowledge_state {
            row.knowledge_state = ks;
        }
        if refresh_epochs {
            row.scope.policy_epoch = anchor_policy;
            row.scope.privacy_epoch = anchor_privacy;
        }
        row.validate_invariants()?;
        row.row_digest = row.compute_digest()?;
        Ok((previous, row.row_digest))
    }

    /// Advances the store's pinned [`LedgerAnchor`] monotonically along the same `site_lineage`.
    pub fn advance_anchor(&mut self, next: LedgerAnchor) -> Result<(), MemoryError> {
        validate_id("site_lineage", &next.site_lineage)?;
        if next.site_lineage != self.anchor.site_lineage {
            return Err(MemoryError::StaleAnchor(format!(
                "lineage mismatch: expected '{}', got '{}'",
                self.anchor.site_lineage, next.site_lineage
            )));
        }
        if next.ledger_epoch < self.anchor.ledger_epoch
            || (next.ledger_epoch == self.anchor.ledger_epoch
                && next.commit_sequence < self.anchor.commit_sequence)
        {
            return Err(MemoryError::StaleAnchor(format!(
                "non-monotonic anchor regression ({}:{} < {}:{})",
                next.ledger_epoch,
                next.commit_sequence,
                self.anchor.ledger_epoch,
                self.anchor.commit_sequence
            )));
        }
        self.anchor = next;
        Ok(())
    }

    /// Inserts a sealed [`MemoryRow`]. Exact-digest replay is idempotent; conflicting payload under
    /// an existing `memory_id` fails closed with [`MemoryError::DuplicateConflict`].
    ///
    /// Also enforces:
    /// - `cancelled == true` fails cleanly with zero state mutation;
    /// - `Accepted` rows require explicit backing evidence edges to be attached or validated via
    ///   [`Self::verify_acceptance_backing`];
    /// - `supersedes` target must exist if named and live in the same `site_id`.
    pub fn insert_row(&mut self, row: MemoryRow, cancelled: bool) -> Result<(), MemoryError> {
        self.insert_row_inner(row, cancelled, false)
    }

    fn insert_row_inner(
        &mut self,
        row: MemoryRow,
        cancelled: bool,
        defer_supersedes: bool,
    ) -> Result<(), MemoryError> {
        if cancelled {
            return Err(MemoryError::Cancelled);
        }
        row.validate_invariants()?;
        if row.recorded_at_anchor_seq > self.anchor.commit_sequence {
            return Err(MemoryError::StaleAnchor(format!(
                "row '{}' anchor_seq {} exceeds store head commit_sequence {}",
                row.memory_id, row.recorded_at_anchor_seq, self.anchor.commit_sequence
            )));
        }
        if let Some(existing) = self.rows.get(&row.memory_id) {
            if existing.row_digest == row.row_digest {
                return Ok(());
            }
            return Err(MemoryError::DuplicateConflict(format!(
                "memory_id '{}' already exists with conflicting digest {}",
                row.memory_id, existing.row_digest
            )));
        }
        if self.rows.len() >= MAX_MEMORY_ROWS {
            return Err(MemoryError::BudgetExceeded {
                bound: "MAX_MEMORY_ROWS",
                observed: self.rows.len().saturating_add(1),
                maximum: MAX_MEMORY_ROWS,
            });
        }
        if !defer_supersedes && let Some(ref sup_id) = row.supersedes {
            let Some(sup_row) = self.rows.get(sup_id) else {
                return Err(MemoryError::NotFound(format!(
                    "superseded memory_id '{sup_id}' not found"
                )));
            };
            if sup_row.scope.site_id != row.scope.site_id {
                return Err(MemoryError::AuthorityRefused(format!(
                    "cross-site supersession refused ('{}' != '{}')",
                    row.scope.site_id, sup_row.scope.site_id
                )));
            }
        }
        self.rows.insert(row.memory_id.clone(), row);
        Ok(())
    }

    /// Inserts a sealed [`MemoryEvidenceEdge`]. Exact-digest replay is idempotent; conflicting
    /// payload under an existing `edge_id` fails closed. Refuses orphan edges and cross-site edges.
    pub fn insert_edge(
        &mut self,
        edge: MemoryEvidenceEdge,
        cancelled: bool,
    ) -> Result<(), MemoryError> {
        if cancelled {
            return Err(MemoryError::Cancelled);
        }
        edge.validate_invariants()?;
        if edge.target_anchor_seq > self.anchor.commit_sequence {
            return Err(MemoryError::StaleAnchor(format!(
                "edge '{}' target_anchor_seq {} exceeds store head commit_sequence {}",
                edge.edge_id, edge.target_anchor_seq, self.anchor.commit_sequence
            )));
        }
        let Some(owner_row) = self.rows.get(&edge.memory_id) else {
            return Err(MemoryError::NotFound(format!(
                "orphan edge '{}': owning memory_id '{}' does not exist",
                edge.edge_id, edge.memory_id
            )));
        };
        if owner_row.scope.site_id != edge.site_id {
            return Err(MemoryError::AuthorityRefused(format!(
                "cross-site edge '{}' refused (edge site '{}' != row site '{}')",
                edge.edge_id, edge.site_id, owner_row.scope.site_id
            )));
        }
        if let Some(existing) = self.edges.get(&edge.edge_id) {
            if existing.edge_digest == edge.edge_digest {
                return Ok(());
            }
            return Err(MemoryError::DuplicateConflict(format!(
                "edge_id '{}' already exists with conflicting digest {}",
                edge.edge_id, existing.edge_digest
            )));
        }
        if self.edges.len() >= MAX_MEMORY_EDGES {
            return Err(MemoryError::BudgetExceeded {
                bound: "MAX_MEMORY_EDGES",
                observed: self.edges.len().saturating_add(1),
                maximum: MAX_MEMORY_EDGES,
            });
        }
        self.edges.insert(edge.edge_id.clone(), edge);
        Ok(())
    }

    /// Verifies that a memory row has at least one non-invalidated, non-redacted `SupportedBy`
    /// edge (or is explicitly an `AntiPattern`/`Counterexample` with adverse evidence) and is NOT
    /// in an unresolved `Indeterminate` state before treating it as evidence-backed accepted advice.
    pub fn verify_acceptance_backing(&self, memory_id: &str) -> Result<usize, MemoryError> {
        let Some(row) = self.rows.get(memory_id) else {
            return Err(MemoryError::NotFound(format!(
                "memory_id '{memory_id}' not found"
            )));
        };
        if row.state == MemoryLifecycleState::Indeterminate {
            return Err(MemoryError::IndeterminateState(format!(
                "memory '{memory_id}' is Indeterminate and must be reconciled before acceptance"
            )));
        }
        let mut backing_domains = BTreeSet::new();
        let mut backing_edges = 0_usize;
        for edge in self.edges.values().filter(|e| e.memory_id == memory_id) {
            if edge.invalidated || edge.redacted {
                continue;
            }
            let counts_as_backing = edge.relation == MemoryEdgeKind::SupportedBy
                || (row.kind.is_cautionary() && edge.relation.is_adverse());
            if counts_as_backing {
                backing_edges = backing_edges.saturating_add(1);
                let domain = edge
                    .shared_failure_domain
                    .clone()
                    .unwrap_or_else(|| format!("edge:{}", edge.edge_id));
                backing_domains.insert(domain);
            }
        }
        if backing_edges == 0 {
            return Err(MemoryError::InvalidInput(format!(
                "memory '{memory_id}' lacks active non-invalidated backing evidence edges"
            )));
        }
        Ok(backing_domains.len())
    }

    /// Source-evidence deletion/redaction cascade (`EIDETIC_ENGINE_CLI.md` §12.6):
    /// deterministically marks every edge pointing to `source_digest` as `invalidated = true` and
    /// transitions dependent rows to `KnowledgeState::Stale` (recording the invalidator) without
    /// silently erasing historical audit entries.
    pub fn invalidate_by_source_digest(
        &mut self,
        source_digest: ContentDigest,
        reason_tag: &str,
        cancelled: bool,
    ) -> Result<SourceInvalidationReport, MemoryError> {
        if cancelled {
            return Err(MemoryError::Cancelled);
        }
        validate_nonzero_sha256("source_digest", source_digest)?;
        validate_id("reason_tag", reason_tag)?;

        let mut invalidated_edge_ids = Vec::new();
        let mut affected_memory_set = BTreeSet::new();

        for (edge_id, edge) in &mut self.edges {
            if edge.target_digest == source_digest && !edge.invalidated {
                edge.invalidated = true;
                edge.edge_digest = edge.compute_digest()?;
                invalidated_edge_ids.push(edge_id.clone());
                affected_memory_set.insert(edge.memory_id.clone());
            }
        }

        let mut affected_memory_ids = Vec::new();
        for mem_id in affected_memory_set {
            if let Some(row) = self.rows.get_mut(&mem_id) {
                row.knowledge_state = KnowledgeState::Stale;
                let tag = format!("source_invalidated:{reason_tag}");
                if !row.invalidators.contains(&tag)
                    && row.invalidators.len() < MAX_MEMORY_PREDICATES
                {
                    row.invalidators.push(tag);
                }
                row.row_digest = row.compute_digest()?;
                affected_memory_ids.push(mem_id);
            }
        }

        let new_store_digest = self.snapshot()?.snapshot_digest;
        Ok(SourceInvalidationReport {
            source_digest,
            invalidated_edge_ids,
            affected_memory_ids,
            new_store_digest,
        })
    }

    /// Produces a sealed canonical [`OperationalMemorySnapshot`] at the current anchor.
    pub fn snapshot(&self) -> Result<OperationalMemorySnapshot, MemoryError> {
        let mut snap = OperationalMemorySnapshot {
            format_version: MEMORY_FORMAT_VERSION,
            anchor: self.anchor.clone(),
            rows: self.rows.values().cloned().collect(),
            edges: self.edges.values().cloned().collect(),
            snapshot_digest: ContentDigest::sha256(b"unsealed-memory-snapshot"),
        };
        snap.snapshot_digest = snap.compute_digest()?;
        Ok(snap)
    }

    /// Executes a strictly capability- and privacy-PRE-FILTERED bounded operational memory query.
    ///
    /// **Non-interference guarantee (`INV-068`, `INV-069`):** unauthorized, cross-site,
    /// privacy-exceeding, redacted, or privacy-TTL-expired rows and edges are excluded BEFORE work
    /// budgeting, edge traversal, ranking, or digesting. Adding or modifying hidden/unauthorized
    /// records produces BIT-IDENTICAL `entries`, `work_units_used`, `truncated`, `absence_boundary`,
    /// and `result_digest`.
    pub fn query_projection(
        &self,
        scope: &MemoryAccessScope,
        query: &MemoryProjectionQuery,
    ) -> Result<MemoryQueryResult, MemoryError> {
        scope.validate(&self.anchor)?;
        if query.limit == 0 || query.limit > MAX_MEMORY_QUERY_LIMIT {
            return Err(MemoryError::BudgetExceeded {
                bound: "query.limit",
                observed: query.limit,
                maximum: MAX_MEMORY_QUERY_LIMIT,
            });
        }
        if query.max_work_units == 0 || query.max_work_units > MAX_MEMORY_QUERY_WORK {
            return Err(MemoryError::BudgetExceeded {
                bound: "query.max_work_units",
                observed: query.max_work_units as usize,
                maximum: MAX_MEMORY_QUERY_WORK as usize,
            });
        }
        if let Some(ref z) = query.zone_id {
            validate_id("query.zone_id", z)?;
        }
        if let Some(ref d) = query.device_generation {
            validate_id("query.device_generation", d)?;
        }
        if let Some(ref m) = query.model_generation {
            validate_id("query.model_generation", m)?;
        }

        // 1. MANDATORY PRE-FILTER BEFORE ANY WORK ACCOUNTING, EXPANSION, OR RANKING!
        let authorized_rows: Vec<&MemoryRow> = self
            .rows
            .values()
            .filter(|row| {
                !row.redacted
                    && row.scope.site_id == scope.site_id
                    && row.privacy_class <= scope.max_privacy_class
                    && scope
                        .granted_capabilities
                        .contains(&row.required_capability)
                    && scope.as_of_ns.0 <= row.scope.privacy_ttl_until_ns.0
            })
            .collect();

        let mut work_used = 0_u32;
        let mut matched: Vec<&MemoryRow> = Vec::new();
        for row in authorized_rows {
            work_used = work_used.saturating_add(1);
            if work_used > query.max_work_units {
                return Err(MemoryError::BudgetExceeded {
                    bound: "query.max_work_units",
                    observed: work_used as usize,
                    maximum: query.max_work_units as usize,
                });
            }
            if !query.include_historical_states && !row.state.is_active_advisory() {
                continue;
            }
            if scope.as_of_ns.0 < row.scope.valid_from_ns.0 {
                continue;
            }
            if let Some(until) = row.scope.valid_until_ns
                && scope.as_of_ns.0 > until.0
            {
                continue;
            }
            if let Some(level) = query.level
                && row.level != level
            {
                continue;
            }
            if let Some(kind) = query.kind
                && row.kind != kind
            {
                continue;
            }
            if let Some(ref z) = query.zone_id
                && !row.scope.zone_ids.is_empty()
                && !row.scope.zone_ids.contains(z)
            {
                continue;
            }
            if let Some(ref d) = query.device_generation
                && !row.scope.device_generations.is_empty()
                && !row.scope.device_generations.contains(d)
            {
                continue;
            }
            if let Some(ref m) = query.model_generation
                && !row.scope.model_generations.is_empty()
                && !row.scope.model_generations.contains(m)
            {
                continue;
            }
            matched.push(row);
        }

        // 2. Deterministic CGSE tie-break ordering!
        matched.sort_by(|a, b| {
            b.freshness
                .importance_bps
                .cmp(&a.freshness.importance_bps)
                .then_with(|| b.freshness.confidence_bps.cmp(&a.freshness.confidence_bps))
                .then_with(|| b.recorded_at.0.cmp(&a.recorded_at.0))
                .then_with(|| a.memory_id.cmp(&b.memory_id))
        });

        let truncated = matched.len() > query.limit;
        if truncated {
            matched.truncate(query.limit);
        }

        // 3. Capability-pre-filtered edge expansion for surviving rows ONLY!
        let mut entries = Vec::with_capacity(matched.len());
        let mut cautionary_row_ids = Vec::new();
        for row in matched {
            let mut edges = Vec::new();
            let mut adverse_edges = Vec::new();
            let mut support_domains = BTreeSet::new();
            let mut has_invalidated_edge = false;

            for edge in self.edges.values().filter(|e| {
                e.memory_id == row.memory_id
                    && !e.redacted
                    && e.site_id == scope.site_id
                    && e.privacy_class <= scope.max_privacy_class
                    && scope.granted_capabilities.contains(&e.required_capability)
            }) {
                work_used = work_used.saturating_add(1);
                if work_used > query.max_work_units {
                    return Err(MemoryError::BudgetExceeded {
                        bound: "query.max_work_units",
                        observed: work_used as usize,
                        maximum: query.max_work_units as usize,
                    });
                }
                if edge.invalidated {
                    has_invalidated_edge = true;
                }
                if edge.relation == MemoryEdgeKind::SupportedBy && !edge.invalidated {
                    let dom = edge
                        .shared_failure_domain
                        .clone()
                        .unwrap_or_else(|| format!("edge:{}", edge.edge_id));
                    support_domains.insert(dom);
                }
                if edge.relation.is_adverse() {
                    adverse_edges.push(edge.clone());
                } else {
                    edges.push(edge.clone());
                }
            }

            if row.kind.is_cautionary() {
                cautionary_row_ids.push(row.memory_id.clone());
            }
            let stale_or_invalidated = row.knowledge_state == KnowledgeState::Stale
                || row.scope.policy_epoch != self.anchor.policy_epoch
                || row.scope.privacy_epoch != self.anchor.privacy_epoch
                || has_invalidated_edge;

            entries.push(ProjectedMemoryEntry {
                row: row.clone(),
                edges,
                adverse_edges,
                independent_support_domains: support_domains.len(),
                stale_or_invalidated,
            });
        }

        let absence_boundary = if entries.is_empty() {
            MemoryAbsenceBoundary::UncertifiedNoMatches
        } else {
            MemoryAbsenceBoundary::MatchesFound
        };

        // Compute result_digest strictly over authorized projection output (NOT unauthorized store rows!).
        let mut enc = CanonicalEncoder::new();
        enc.text(MEMORY_QUERY_DIGEST_DOMAIN);
        encode_anchor(&mut enc, &self.anchor);
        enc.text(MEMORY_TIE_BREAK_RULE);
        enc.bool(truncated);
        enc.u32(work_used);
        enc.u64(entries.len() as u64);
        for entry in &entries {
            enc.digest(entry.row.row_digest);
            enc.u64(entry.edges.len() as u64);
            for e in &entry.edges {
                enc.digest(e.edge_digest);
            }
            enc.u64(entry.adverse_edges.len() as u64);
            for e in &entry.adverse_edges {
                enc.digest(e.edge_digest);
            }
            enc.u64(entry.independent_support_domains as u64);
            enc.bool(entry.stale_or_invalidated);
        }
        let result_digest = ContentDigest::sha256(
            &enc.finish_checked()
                .map_err(|e| MemoryError::MalformedWire(e.to_string()))?,
        );
        // High-water commitment bound strictly to the authoritative anchor state root so hidden
        // rows from other sites/principals cannot even leak through store_high_water_digest!
        let mut hw_enc = CanonicalEncoder::new();
        hw_enc.text("operational_memory_high_water.v1");
        encode_anchor(&mut hw_enc, &self.anchor);
        let store_high_water_digest = ContentDigest::sha256(
            &hw_enc
                .finish_checked()
                .map_err(|e| MemoryError::MalformedWire(e.to_string()))?,
        );

        Ok(MemoryQueryResult {
            anchor: self.anchor.clone(),
            high_water_seq: self.anchor.commit_sequence,
            store_high_water_digest,
            exactness: "exact_prefiltered_reference",
            tie_break_rule: MEMORY_TIE_BREAK_RULE,
            absence_boundary,
            certifies_physical_absence: false,
            grants_effect_authority: false,
            entries,
            cautionary_row_ids,
            work_units_used: work_used,
            work_budget: query.max_work_units,
            truncated,
            result_digest,
        })
    }
}
