#![forbid(unsafe_code)]
//! Durable application-owned task projection over MCP (`FSS-178`, `fss-x4a.25.3`;
//! `docs/deep-dives/FASTMCP_RUST.md §2.6`, `AVIEW-005`, `INV-099/105/108/115`,
//! `SLO-AGENT-OBLIGATION-001`).
//!
//! Long operations (archive export, model backfill, calibration solve, twin reconstruction,
//! deletion closure, retrievability scrub) are owned durably by the application/runtime layer
//! below MCP, never by an ephemeral in-memory MCP transport map. MCP exposes bounded,
//! capability- and privacy-scoped observation (`AVIEW-005` `operation`), cooperative
//! cancellation presentation, and advisory progress notifications without ever gaining effect
//! authority or laundering task state.
//!
//! Guarantees:
//! - **Application-owned durability (`FASTMCP_RUST.md §2.6`):** every task state transition,
//!   checkpoint, owned obligation, resume fence, and reconciliation is sealed in a hash-chained
//!   canonical binary journal (`TaskJournalStore`) with compare-and-append fencing and rollback
//!   pin checking.
//! - **Crash/restart recovery without silent loss (`SLO-AGENT-OBLIGATION-001`):** cold reopen
//!   verifies every record from genesis, increments `resume_fence` on surviving non-terminal tasks
//!   (invalidating stale writers), classifies interrupted effectful in-flight tasks fail-closed as
//!   `Indeterminate` (never silently dropped as `Cancelled` or falsely marked `Completed`), and
//!   moves interrupted pure read-only tasks to `Blocked` resumable from `last_checkpoint`.
//! - **Non-collapsed orthogonal axes (`INV-099`, `INV-105`):** `DurableTaskState` preserves
//!   `Staged`, `Accepted`, `Running`, `Waiting`, `Blocked`, `Cancelling`, `Completed`,
//!   `Cancelled`, `Failed`, `PanickedQuarantined`, `Indeterminate`, and `ReconciledTerminal`
//!   orthogonally from `KnowledgeState`, `ProvenanceClass`, `TaskAccessTransform`, and
//!   `TaskEffectOutcome`.
//! - **Protected possible worlds & non-truncating MCP bounds (`INV-108`):** `protected_world_digests`
//!   and indeterminate/reconciliation warnings survive redaction, restart, and projection. An
//!   over-ceiling projection refuses whole with explicit guidance rather than truncating mid-object.
//! - **Advisory progress != durable state:** `McpProgressNotification` carries
//!   `is_durable_state = false` and never mutates durable journal history or upgrades task state.
//! - **Zero secrets, zero ambient authority:** secret-like substrings are rejected fail-closed
//!   and never echoed into journals, projections, or error diagnostics.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use fss_core::agent_operation::AgentOperation;
use fss_core::agent_response::{ResponseOutcome, ResponseSafeRetry, ResponseTaskState};
use fss_core::agent_view::AgentView;
use fss_core::effect::ObligationState;
use fss_core::json_input::MAX_MCP_TOOL_OUTPUT_BYTES;
use fss_core::{
    BudgetDimension, BudgetVector, CanonicalDecode, CanonicalDecoder, CanonicalEncode,
    CanonicalEncoder, ContentDigest, DigestAlgorithm, KnowledgeState, LedgerAnchor, ObligationId,
    OperationId, ProvenanceClass, ResourcePressure, TaskId, TimestampNs,
};

use crate::budget::BudgetLedger;
use crate::cancellation::CancelOutcome;

/// Registered digest domain for durable MCP task journal records
/// (`SCHEMA-DOMAIN-MCP-DURABLE-TASK-RECORD-001`).
pub const MCP_DURABLE_TASK_RECORD_DOMAIN: &str = "fss.mcp.durable_task_record.v1";

/// Registered digest domain for bounded `AVIEW-005` MCP task projections
/// (`SCHEMA-DOMAIN-MCP-DURABLE-TASK-PROJECTION-001`).
pub const MCP_DURABLE_TASK_PROJECTION_DOMAIN: &str = "fss.mcp.durable_task_projection.v1";

/// Registered digest domain for durable MCP task journal audits
/// (`SCHEMA-DOMAIN-MCP-DURABLE-TASK-AUDIT-001`).
pub const MCP_DURABLE_TASK_AUDIT_DOMAIN: &str = "fss.mcp.durable_task_audit.v1";

/// Canonical schema string for the `AVIEW-005` operation projection JSON document.
pub const MCP_TASK_PROJECTION_SCHEMA: &str = "fss.mcp.durable_task_projection.v1";

/// Binary journal record format version.
pub const MCP_TASK_JOURNAL_FORMAT_VERSION: u32 = 1;

/// Maximum serialized byte size of one durable task journal record (128 KiB).
pub const MAX_TASK_RECORD_BYTES: usize = 128 * 1024;

/// Maximum total records retained in one durable task journal.
pub const MAX_TASK_HISTORY_RECORDS: usize = 16_384;

/// Maximum distinct tasks tracked in one durable task ledger instance.
pub const MAX_TRACKED_DURABLE_TASKS: usize = 256;

/// Maximum owned obligations attached to a single durable task.
pub const MAX_OBLIGATIONS_PER_TASK: usize = 32;

/// Maximum protected possible-world digests attached to a single durable task.
pub const MAX_PROTECTED_WORLDS_PER_TASK: usize = 32;

/// Maximum tasks returned in one bounded `list_tasks` MCP projection page.
pub const MAX_TASK_LIST_PAGE_ENTRIES: usize = 64;

/// Maximum byte length of bounded short metadata labels (`idempotency_key`, `stage_label`, etc.).
pub const MAX_SHORT_LABEL_BYTES: usize = 128;

/// Maximum byte length of bounded reasons, predicates, and notes.
pub const MAX_DETAIL_TEXT_BYTES: usize = 512;

/// Capability granting cross-principal read-only observation of durable tasks.
pub const CAP_TASK_OBSERVE_ALL: &str = "task:observe_all";

/// Capability granting cooperative cancellation requests over durable tasks.
pub const CAP_TASK_CANCEL: &str = "task:cancel";

/// Capability granting explicit reconciliation of `Indeterminate` durable tasks.
pub const CAP_TASK_RECONCILE: &str = "task:reconcile";

/// Secret-like markers rejected across all task fields so credentials never enter journals or MCP output.
const SECRET_MARKERS: [&str; 9] = [
    "password=",
    "passwd=",
    "secret=",
    "api_key=",
    "apikey=",
    "bearer ",
    "token=",
    "authorization:",
    "-----begin ",
];

fn contains_secret_marker(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    SECRET_MARKERS.iter().any(|m| lower.contains(m))
}

fn contains_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn validate_short_text(value: &str, field: &'static str) -> Result<(), DurableTaskError> {
    if value.is_empty() || value.len() > MAX_SHORT_LABEL_BYTES || contains_control_chars(value) {
        return Err(DurableTaskError::InvalidInput { field });
    }
    if contains_secret_marker(value) {
        return Err(DurableTaskError::SecretRejected { field });
    }
    Ok(())
}

fn validate_detail_text(value: &str, field: &'static str) -> Result<(), DurableTaskError> {
    if value.is_empty() || value.len() > MAX_DETAIL_TEXT_BYTES || contains_control_chars(value) {
        return Err(DurableTaskError::InvalidInput { field });
    }
    if contains_secret_marker(value) {
        return Err(DurableTaskError::SecretRejected { field });
    }
    Ok(())
}

fn valid_sha256_nonzero(digest: ContentDigest) -> bool {
    digest.algorithm() == DigestAlgorithm::Sha256
        && !digest.is_laboratory()
        && digest.bytes() != [0; 32]
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use core::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Independently retainable commitment to a durable task journal prefix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TaskJournalPin {
    /// One-based sequence number of the committed journal record.
    pub sequence: u64,
    /// SHA-256 digest of the canonical record at `sequence`.
    pub record_digest: ContentDigest,
}

/// Typed fail-closed errors returned by the durable task ledger and MCP projection adapter.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DurableTaskError {
    /// Input field was empty, malformed, control-bearing, or exceeded hard bounds.
    InvalidInput {
        /// Bounded static field name (never echoes caller input).
        field: &'static str,
    },
    /// Input field contained secret-like material and was refused without echoing its value.
    SecretRejected {
        /// Bounded static field name (never echoes caller input).
        field: &'static str,
    },
    /// Policy epoch was zero or carried an unpinned `"latest"` generation label.
    InvalidPolicyEpochs(&'static str),
    /// Task ID already exists under a different specification.
    DuplicateTaskId,
    /// Same `idempotency_key` was resubmitted with conflicting payload/authority/basis.
    IdempotencyConflict,
    /// Requested task does not exist or is invisible to the caller.
    NotFound,
    /// Caller principal or capability set is not authorized for the requested action.
    AccessDenied(&'static str),
    /// Caller presented a stale `ContractBasis` digest.
    StaleContractBasis,
    /// Caller presented a stale policy epoch or anchor generation.
    StalePolicyEpoch,
    /// Caller presented a stale `resume_fence` (for example from before process restart).
    StaleResumeFence {
        /// Current authoritative resume fence.
        expected: u64,
        /// Stale fence presented by caller.
        provided: u64,
    },
    /// Requested state transition is illegal from the task's current state.
    InvalidTransition {
        /// Current task state.
        from: DurableTaskState,
        /// Rejected transition label.
        action: &'static str,
    },
    /// Task cannot complete while owned obligations remain `Pending` or `Indeterminate`.
    ObligationsNotTerminal {
        /// Number of non-verified obligations blocking completion.
        remaining: usize,
    },
    /// Named obligation was not found on this task.
    UnknownObligation,
    /// Caller timestamp regressed relative to the task's last durable timestamp.
    ClockRegression {
        /// Previous durable timestamp.
        previous: TimestampNs,
        /// Rejected timestamp.
        observed: TimestampNs,
    },
    /// Work spend exceeded the task's declared `BudgetVector`.
    BudgetOverdraft {
        /// Exhausted dimension.
        dimension: BudgetDimension,
        /// Requested spend.
        requested: u64,
        /// Remaining allowance.
        remaining: u64,
    },
    /// Active task, obligation, protected-world, or journal history capacity reached its ceiling.
    CapacityExceeded(&'static str),
    /// Serialized MCP projection exceeded caller or protocol byte ceiling without truncation.
    OutputBudgetExceeded {
        /// Actual serialized projection size in bytes.
        actual_bytes: usize,
        /// Enforced maximum ceiling in bytes.
        max_bytes: usize,
    },
    /// Underlying durable journal storage failed cleanly before mutation.
    StorageError(String),
    /// Prior journal append had an ambiguous outcome; writer is poisoned until cold reopen.
    JournalPoisoned,
    /// Journal history failed canonical decode, hash-chain, format-version, or replay checks.
    CorruptJournal(&'static str),
    /// Independently retained minimum journal pin is absent from recovered history (rollback).
    PinMismatch,
    /// Projection or audit digest verification failed due to tampering or invariant violation.
    Tampered(&'static str),
}

impl DurableTaskError {
    /// Stable registered error code suitable for machine-readable MCP/CLI diagnostics.
    #[must_use]
    pub const fn stable_code(&self) -> &'static str {
        match self {
            Self::InvalidInput { .. } | Self::InvalidPolicyEpochs(_) => {
                "ERR-MCP-TASK-INVALID-INPUT-001"
            }
            Self::SecretRejected { .. } => "ERR-MCP-TASK-SECRET-REJECTED-001",
            Self::DuplicateTaskId | Self::IdempotencyConflict => "ERR-IDEMPOTENCY-CONFLICT-001",
            Self::NotFound => "ERR-MCP-TASK-NOT-FOUND-001",
            Self::AccessDenied(_) => "ERR-MCP-TASK-ACCESS-DENIED-001",
            Self::StaleContractBasis => "ERR-MCP-TASK-STALE-BASIS-001",
            Self::StalePolicyEpoch => "ERR-MCP-TASK-STALE-EPOCH-001",
            Self::StaleResumeFence { .. } => "ERR-MCP-TASK-STALE-FENCE-001",
            Self::InvalidTransition { .. } => "ERR-MCP-TASK-INVALID-TRANSITION-001",
            Self::ObligationsNotTerminal { .. } => "ERR-MCP-TASK-OBLIGATIONS-OPEN-001",
            Self::UnknownObligation => "ERR-MCP-TASK-UNKNOWN-OBLIGATION-001",
            Self::ClockRegression { .. } => "ERR-MCP-TASK-CLOCK-REGRESSION-001",
            Self::BudgetOverdraft { .. } => "ERR-MCP-TASK-BUDGET-EXCEEDED-001",
            Self::CapacityExceeded(_) => "ERR-MCP-TASK-CAPACITY-001",
            Self::OutputBudgetExceeded { .. } => "ERR-MCP-TASK-OUTPUT-CEILING-001",
            Self::StorageError(_) => "ERR-MCP-TASK-STORAGE-001",
            Self::JournalPoisoned => "ERR-MCP-TASK-JOURNAL-POISONED-001",
            Self::CorruptJournal(_) => "ERR-MCP-TASK-CORRUPT-JOURNAL-001",
            Self::PinMismatch => "ERR-MCP-TASK-PIN-MISMATCH-001",
            Self::Tampered(_) => "ERR-MCP-TASK-TAMPERED-001",
        }
    }
}

impl fmt::Display for DurableTaskError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput { field } => {
                write!(f, "{}: invalid bounded field '{field}'", self.stable_code())
            }
            Self::SecretRejected { field } => write!(
                f,
                "{}: secret-like value refused in field '{field}'",
                self.stable_code()
            ),
            Self::InvalidPolicyEpochs(msg) => write!(f, "{}: {msg}", self.stable_code()),
            Self::DuplicateTaskId => write!(f, "{}: duplicate durable task id", self.stable_code()),
            Self::IdempotencyConflict => write!(
                f,
                "{}: idempotency key already bound to different task specification",
                self.stable_code()
            ),
            Self::NotFound => write!(f, "{}: durable task not found", self.stable_code()),
            Self::AccessDenied(msg) => write!(f, "{}: {msg}", self.stable_code()),
            Self::StaleContractBasis => {
                write!(f, "{}: contract basis digest mismatch", self.stable_code())
            }
            Self::StalePolicyEpoch => write!(f, "{}: stale policy epoch", self.stable_code()),
            Self::StaleResumeFence { expected, provided } => write!(
                f,
                "{}: stale resume fence (expected {expected}, provided {provided})",
                self.stable_code()
            ),
            Self::InvalidTransition { from, action } => write!(
                f,
                "{}: cannot execute '{action}' from state '{}'",
                self.stable_code(),
                from.as_str()
            ),
            Self::ObligationsNotTerminal { remaining } => write!(
                f,
                "{}: cannot complete task with {remaining} non-verified obligation(s)",
                self.stable_code()
            ),
            Self::UnknownObligation => {
                write!(f, "{}: obligation not owned by task", self.stable_code())
            }
            Self::ClockRegression { previous, observed } => write!(
                f,
                "{}: clock regressed from {} to {}",
                self.stable_code(),
                previous.0,
                observed.0
            ),
            Self::BudgetOverdraft {
                dimension,
                requested,
                remaining,
            } => write!(
                f,
                "{}: budget overdraft in {} (requested {requested}, remaining {remaining})",
                self.stable_code(),
                dimension.as_str()
            ),
            Self::CapacityExceeded(msg) => write!(f, "{}: {msg}", self.stable_code()),
            Self::OutputBudgetExceeded {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "{}: projection size {actual_bytes} exceeds ceiling {max_bytes} without truncation",
                self.stable_code()
            ),
            Self::StorageError(msg) => write!(f, "{}: storage refused: {msg}", self.stable_code()),
            Self::JournalPoisoned => write!(
                f,
                "{}: journal writer poisoned after ambiguous write; cold reopen required",
                self.stable_code()
            ),
            Self::CorruptJournal(msg) => {
                write!(f, "{}: corrupt task journal: {msg}", self.stable_code())
            }
            Self::PinMismatch => write!(
                f,
                "{}: retained minimum pin missing from recovered task journal",
                self.stable_code()
            ),
            Self::Tampered(msg) => {
                write!(f, "{}: verification failed: {msg}", self.stable_code())
            }
        }
    }
}

impl std::error::Error for DurableTaskError {}

/// Immutable pinned epochs bound to a durable task (`FASTMCP_RUST.md §2.6`).
/// All numeric epochs are nonzero; no `"latest"` floating generation is permitted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TaskPolicyEpochs {
    /// Schema generation epoch (nonzero).
    pub schema_epoch: u64,
    /// Adapter registry epoch (nonzero).
    pub adapter_epoch: u64,
    /// Model generation epoch (nonzero).
    pub model_epoch: u64,
    /// Calibration generation epoch (nonzero).
    pub calibration_epoch: u64,
    /// Policy generation epoch (nonzero).
    pub policy_epoch: u64,
}

impl TaskPolicyEpochs {
    /// Validates that every pinned epoch is strictly positive.
    pub fn validate(&self) -> Result<(), DurableTaskError> {
        if self.schema_epoch == 0
            || self.adapter_epoch == 0
            || self.model_epoch == 0
            || self.calibration_epoch == 0
            || self.policy_epoch == 0
        {
            return Err(DurableTaskError::InvalidPolicyEpochs(
                "all task policy epochs must be nonzero pinned generations",
            ));
        }
        Ok(())
    }

    fn encode(&self, e: &mut CanonicalEncoder) {
        e.u64(self.schema_epoch);
        e.u64(self.adapter_epoch);
        e.u64(self.model_epoch);
        e.u64(self.calibration_epoch);
        e.u64(self.policy_epoch);
    }

    fn decode(d: &mut CanonicalDecoder<'_>) -> Result<Self, DurableTaskError> {
        let bad = |_| DurableTaskError::CorruptJournal("failed decoding TaskPolicyEpochs");
        let epochs = Self {
            schema_epoch: d.u64().map_err(bad)?,
            adapter_epoch: d.u64().map_err(bad)?,
            model_epoch: d.u64().map_err(bad)?,
            calibration_epoch: d.u64().map_err(bad)?,
            policy_epoch: d.u64().map_err(bad)?,
        };
        epochs
            .validate()
            .map_err(|_| DurableTaskError::CorruptJournal("zero policy epoch in journal"))?;
        Ok(epochs)
    }
}

/// Distinct non-collapsed lifecycle states of an application-owned durable task.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum DurableTaskState {
    /// Staged durably in the journal; execution has not been accepted yet.
    Staged,
    /// Accepted by the application runtime; ready to start or resume.
    Accepted,
    /// Actively executing under the current `resume_fence`.
    Running,
    /// Parked durably waiting on an external predicate, wake signal, or approval.
    Waiting,
    /// Blocked on a named dependency, pressure floor, or post-restart resume gate.
    Blocked,
    /// Cooperative cancellation requested; draining owned work before finalizing.
    Cancelling,
    /// Completed normally with verified terminal obligations and `result_or_failure_root`.
    Completed,
    /// Drained cleanly after cooperative cancellation with zero leaked obligations.
    Cancelled,
    /// Failed with an expected domain error and bounded failure root.
    Failed,
    /// Quarantined panic unwind; never flattened to an ordinary domain error.
    PanickedQuarantined,
    /// Outcome ambiguous (non-cooperative drain timeout, crash during effectful execution,
    /// or lost external acknowledgement); explicit reconciliation required before retry.
    Indeterminate,
    /// Formerly `Indeterminate` task resolved terminally via explicit reconciliation proof.
    ReconciledTerminal,
}

impl DurableTaskState {
    /// Stable canonical string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Staged => "staged",
            Self::Accepted => "accepted",
            Self::Running => "running",
            Self::Waiting => "waiting",
            Self::Blocked => "blocked",
            Self::Cancelling => "cancelling",
            Self::Completed => "completed",
            Self::Cancelled => "cancelled",
            Self::Failed => "failed",
            Self::PanickedQuarantined => "panicked_quarantined",
            Self::Indeterminate => "indeterminate",
            Self::ReconciledTerminal => "reconciled_terminal",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Staged => 1,
            Self::Accepted => 2,
            Self::Running => 3,
            Self::Waiting => 4,
            Self::Blocked => 5,
            Self::Cancelling => 6,
            Self::Completed => 7,
            Self::Cancelled => 8,
            Self::Failed => 9,
            Self::PanickedQuarantined => 10,
            Self::Indeterminate => 11,
            Self::ReconciledTerminal => 12,
        }
    }

    /// Decodes a `DurableTaskState` from its canonical wire tag.
    pub fn from_tag(tag: u8) -> Result<Self, DurableTaskError> {
        match tag {
            1 => Ok(Self::Staged),
            2 => Ok(Self::Accepted),
            3 => Ok(Self::Running),
            4 => Ok(Self::Waiting),
            5 => Ok(Self::Blocked),
            6 => Ok(Self::Cancelling),
            7 => Ok(Self::Completed),
            8 => Ok(Self::Cancelled),
            9 => Ok(Self::Failed),
            10 => Ok(Self::PanickedQuarantined),
            11 => Ok(Self::Indeterminate),
            12 => Ok(Self::ReconciledTerminal),
            _ => Err(DurableTaskError::CorruptJournal(
                "unknown DurableTaskState tag",
            )),
        }
    }

    /// Returns `true` if this state is permanently terminal (no further execution).
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed
                | Self::Cancelled
                | Self::Failed
                | Self::PanickedQuarantined
                | Self::ReconciledTerminal
        )
    }

    /// Maps to the registered `fss/1` `ResponseTaskState` vocabulary (`fss-core`).
    #[must_use]
    pub const fn to_response_task_state(self) -> ResponseTaskState {
        match self {
            Self::Staged | Self::Accepted => ResponseTaskState::Accepted,
            Self::Running | Self::Cancelling => ResponseTaskState::Running,
            Self::Waiting => ResponseTaskState::Waiting,
            Self::Blocked => ResponseTaskState::Blocked,
            Self::Completed
            | Self::Cancelled
            | Self::Failed
            | Self::PanickedQuarantined
            | Self::ReconciledTerminal => ResponseTaskState::Terminal,
            Self::Indeterminate => ResponseTaskState::Indeterminate,
        }
    }

    /// Maps to the registered `fss/1` `ResponseOutcome` vocabulary (`fss-core`).
    #[must_use]
    pub const fn to_response_outcome(self) -> ResponseOutcome {
        match self {
            Self::Staged
            | Self::Accepted
            | Self::Running
            | Self::Waiting
            | Self::Completed
            | Self::ReconciledTerminal => ResponseOutcome::Ok,
            Self::Blocked => ResponseOutcome::Partial,
            Self::Cancelling | Self::Cancelled => ResponseOutcome::Cancelled,
            Self::Failed => ResponseOutcome::Error,
            Self::PanickedQuarantined => ResponseOutcome::Panicked,
            Self::Indeterminate => ResponseOutcome::Indeterminate,
        }
    }
}

/// Orthogonal access-transform axis recorded on every MCP task projection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TaskAccessTransform {
    /// Full owner/authorized projection within the principal's privacy scope.
    UnredactedScoped,
    /// Sensitive stage notes or detail text redacted due to narrowed viewer privacy scope;
    /// protected worlds, obligations, and indeterminate warnings remain visible.
    PrivacyRedacted,
    /// Read-only capability-restricted projection without cancellation/reconciliation affordances.
    CapabilityRestricted,
}

impl TaskAccessTransform {
    /// Canonical string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnredactedScoped => "unredacted_scoped",
            Self::PrivacyRedacted => "privacy_redacted",
            Self::CapabilityRestricted => "capability_restricted",
        }
    }
}

/// Orthogonal effect-outcome axis kept separate from task lifecycle state and knowledge state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TaskEffectOutcome {
    /// Pure read/cognition task with no external effect boundary.
    None,
    /// Effect intent durably prepared; not yet dispatched.
    Prepared,
    /// Effect dispatched; awaiting verification.
    Dispatched,
    /// External effect verified with proof digest.
    Verified,
    /// Effect failed cleanly before or during execution.
    Failed,
    /// Effect cancelled cleanly before external commitment.
    Cancelled,
    /// External effect outcome is ambiguous; explicit reconciliation required.
    Indeterminate,
}

impl TaskEffectOutcome {
    /// Canonical string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Prepared => "prepared",
            Self::Dispatched => "dispatched",
            Self::Verified => "verified",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Indeterminate => "indeterminate",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Prepared => 1,
            Self::Dispatched => 2,
            Self::Verified => 3,
            Self::Failed => 4,
            Self::Cancelled => 5,
            Self::Indeterminate => 6,
        }
    }

    /// Decodes a `TaskEffectOutcome` from its canonical wire tag.
    pub fn from_tag(tag: u8) -> Result<Self, DurableTaskError> {
        match tag {
            0 => Ok(Self::None),
            1 => Ok(Self::Prepared),
            2 => Ok(Self::Dispatched),
            3 => Ok(Self::Verified),
            4 => Ok(Self::Failed),
            5 => Ok(Self::Cancelled),
            6 => Ok(Self::Indeterminate),
            _ => Err(DurableTaskError::CorruptJournal(
                "unknown TaskEffectOutcome tag",
            )),
        }
    }
}

/// Terminal reconciliation disposition for a formerly `Indeterminate` durable task.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReconciledDisposition {
    /// Independent evidence proved the external operation completed as intended.
    ConfirmedCompleted,
    /// Independent evidence proved the external operation did not apply.
    ConfirmedNotApplied,
    /// Explicit compensating action restored a safe terminal state.
    Compensated,
}

impl ReconciledDisposition {
    /// Canonical string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConfirmedCompleted => "confirmed_completed",
            Self::ConfirmedNotApplied => "confirmed_not_applied",
            Self::Compensated => "compensated",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::ConfirmedCompleted => 1,
            Self::ConfirmedNotApplied => 2,
            Self::Compensated => 3,
        }
    }

    /// Decodes a `ReconciledDisposition` from its canonical wire tag.
    pub fn from_tag(tag: u8) -> Result<Self, DurableTaskError> {
        match tag {
            1 => Ok(Self::ConfirmedCompleted),
            2 => Ok(Self::ConfirmedNotApplied),
            3 => Ok(Self::Compensated),
            _ => Err(DurableTaskError::CorruptJournal(
                "unknown ReconciledDisposition tag",
            )),
        }
    }
}

/// One durable obligation owned by a long-running task.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TaskObligationRecord {
    /// Stable obligation identifier.
    pub obligation_id: ObligationId,
    /// Explicit predicate defining what constitutes terminal proof.
    pub expected_proof: String,
    /// Current canonical obligation state.
    pub state: ObligationState,
    /// Optional content digest of the verifying or reconciling proof artifact.
    pub proof_digest: Option<ContentDigest>,
}

impl TaskObligationRecord {
    /// Creates a new `Pending` obligation after validating bounded, secret-free predicate text.
    pub fn pending(
        obligation_id: ObligationId,
        expected_proof: impl Into<String>,
    ) -> Result<Self, DurableTaskError> {
        let expected_proof = expected_proof.into();
        validate_detail_text(&expected_proof, "expected_proof")?;
        Ok(Self {
            obligation_id,
            expected_proof,
            state: ObligationState::Pending,
            proof_digest: None,
        })
    }

    fn encode(&self, e: &mut CanonicalEncoder) {
        self.obligation_id.encode_canonical(e);
        e.text(&self.expected_proof);
        e.tag(obligation_state_tag(self.state));
        encode_opt_digest(e, self.proof_digest);
    }

    fn decode(d: &mut CanonicalDecoder<'_>) -> Result<Self, DurableTaskError> {
        let bad = |_| DurableTaskError::CorruptJournal("failed decoding TaskObligationRecord");
        let obligation_id = ObligationId::decode_canonical(d).map_err(bad)?;
        let expected_proof = d.text().map_err(bad)?.to_owned();
        validate_detail_text(&expected_proof, "expected_proof")
            .map_err(|_| DurableTaskError::CorruptJournal("invalid obligation predicate"))?;
        let state = obligation_state_from_tag(d.tag().map_err(bad)?)?;
        let proof_digest = decode_opt_digest(d)?;
        Ok(Self {
            obligation_id,
            expected_proof,
            state,
            proof_digest,
        })
    }
}

const fn obligation_state_tag(state: ObligationState) -> u8 {
    match state {
        ObligationState::Pending => 1,
        ObligationState::Verified => 2,
        ObligationState::Failed => 3,
        ObligationState::Cancelled => 4,
        ObligationState::Indeterminate => 5,
    }
}

fn obligation_state_from_tag(tag: u8) -> Result<ObligationState, DurableTaskError> {
    match tag {
        1 => Ok(ObligationState::Pending),
        2 => Ok(ObligationState::Verified),
        3 => Ok(ObligationState::Failed),
        4 => Ok(ObligationState::Cancelled),
        5 => Ok(ObligationState::Indeterminate),
        _ => Err(DurableTaskError::CorruptJournal(
            "unknown ObligationState tag",
        )),
    }
}

const fn obligation_state_str(state: ObligationState) -> &'static str {
    match state {
        ObligationState::Pending => "pending",
        ObligationState::Verified => "verified",
        ObligationState::Failed => "failed",
        ObligationState::Cancelled => "cancelled",
        ObligationState::Indeterminate => "indeterminate",
    }
}

/// Durable checkpoint recorded in the task journal (`FASTMCP_RUST.md §2.6`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TaskCheckpoint {
    /// Monotone 1-based checkpoint sequence within this task.
    pub checkpoint_sequence: u64,
    /// Content digest of the durable checkpoint state root.
    pub checkpoint_digest: ContentDigest,
    /// Caller-supplied monotonic timestamp at checkpoint commit.
    pub committed_at: TimestampNs,
    /// Completed work units at this durable checkpoint.
    pub completed_units: u64,
    /// Optional known total work units (explicitly `None` if unknown).
    pub total_units: Option<u64>,
    /// Bounded stage label (redacted when projected to a narrower privacy scope).
    pub stage_label: String,
}

impl TaskCheckpoint {
    fn encode(&self, e: &mut CanonicalEncoder) {
        e.u64(self.checkpoint_sequence);
        e.digest(self.checkpoint_digest);
        e.i128(self.committed_at.0);
        e.u64(self.completed_units);
        encode_opt_u64(e, self.total_units);
        e.text(&self.stage_label);
    }

    fn decode(d: &mut CanonicalDecoder<'_>) -> Result<Self, DurableTaskError> {
        let bad = |_| DurableTaskError::CorruptJournal("failed decoding TaskCheckpoint");
        let checkpoint_sequence = d.u64().map_err(bad)?;
        let checkpoint_digest = d.digest().map_err(bad)?;
        if checkpoint_sequence == 0 || !valid_sha256_nonzero(checkpoint_digest) {
            return Err(DurableTaskError::CorruptJournal(
                "invalid checkpoint digest/sequence",
            ));
        }
        let committed_at = TimestampNs(d.i128().map_err(bad)?);
        let completed_units = d.u64().map_err(bad)?;
        let total_units = decode_opt_u64(d)?;
        if let Some(total) = total_units
            && completed_units > total
        {
            return Err(DurableTaskError::CorruptJournal(
                "checkpoint completed_units exceeds total_units",
            ));
        }
        let stage_label = d.text().map_err(bad)?.to_owned();
        validate_short_text(&stage_label, "stage_label")
            .map_err(|_| DurableTaskError::CorruptJournal("invalid checkpoint stage label"))?;
        Ok(Self {
            checkpoint_sequence,
            checkpoint_digest,
            committed_at,
            completed_units,
            total_units,
            stage_label,
        })
    }
}

/// Specification submitted to stage a new application-owned durable task.
#[derive(Clone, Debug, PartialEq)]
pub struct DurableTaskSpec {
    /// Stable never-reused task identity.
    pub task_id: TaskId,
    /// Bounded idempotency key for safe duplicate submission detection.
    pub idempotency_key: String,
    /// Canonical `fss/1` agent operation (`AOP-*`; no transport-invented verbs).
    pub operation: AgentOperation,
    /// Operation instance identity.
    pub operation_id: OperationId,
    /// Owning principal label (never secret-bearing).
    pub principal: String,
    /// Narrowed capability set bound into `principal_and_capability_digest`.
    pub capabilities: Vec<String>,
    /// Privacy scope governing task details and redaction.
    pub privacy_scope: String,
    /// Contract basis digest negotiated for this task.
    pub contract_basis_digest: ContentDigest,
    /// Exact MVCC ledger anchor this task is grounded in.
    pub basis_anchor: LedgerAnchor,
    /// Content digest of the immutable task input graph/specification.
    pub input_root: ContentDigest,
    /// Pinned non-latest policy/model/schema/adapter/calibration epochs.
    pub policy_epochs: TaskPolicyEpochs,
    /// Whether this task crosses an external/durable effect boundary.
    pub effectful: bool,
    /// Initial owned obligations that must reach terminal state before completion.
    pub initial_obligations: Vec<TaskObligationRecord>,
    /// Protected possible-world digests that must never disappear across projection/restart.
    pub protected_world_digests: Vec<ContentDigest>,
    /// Multidimensional budget ceiling for this task.
    pub budget_limit: BudgetVector,
}

impl DurableTaskSpec {
    /// Computes the canonical `principal_and_capability_digest` binding principal, sorted
    /// deduplicated capabilities, and privacy scope (`FASTMCP_RUST.md §2.6`).
    #[must_use]
    pub fn principal_and_capability_digest(&self) -> ContentDigest {
        let caps: BTreeSet<&str> = self.capabilities.iter().map(String::as_str).collect();
        let mut e = CanonicalEncoder::new();
        e.text(MCP_DURABLE_TASK_RECORD_DOMAIN);
        e.text("principal_scope");
        e.text(&self.principal);
        e.text(&self.privacy_scope);
        e.u64(caps.len() as u64);
        for cap in &caps {
            e.text(cap);
        }
        ContentDigest::sha256(&e.finish())
    }

    /// Computes a canonical fingerprint of the task specification for exact idempotency checking.
    #[must_use]
    pub fn specification_digest(&self) -> ContentDigest {
        let mut e = CanonicalEncoder::new();
        e.text(MCP_DURABLE_TASK_RECORD_DOMAIN);
        e.text("spec");
        encode_task_id(&mut e, &self.task_id);
        e.text(&self.idempotency_key);
        e.text(self.operation.id());
        self.operation_id.encode_canonical(&mut e);
        e.digest(self.principal_and_capability_digest());
        e.digest(self.contract_basis_digest);
        self.basis_anchor.encode_canonical(&mut e);
        e.digest(self.input_root);
        self.policy_epochs.encode(&mut e);
        e.bool(self.effectful);
        e.u64(self.initial_obligations.len() as u64);
        for ob in &self.initial_obligations {
            ob.encode(&mut e);
        }
        let mut worlds = self.protected_world_digests.clone();
        worlds.sort_by_key(|d| d.bytes());
        e.u64(worlds.len() as u64);
        for w in &worlds {
            e.digest(*w);
        }
        encode_budget_vector(&mut e, &self.budget_limit);
        ContentDigest::sha256(&e.finish())
    }

    fn validate(&self) -> Result<(), DurableTaskError> {
        validate_short_text(&self.idempotency_key, "idempotency_key")?;
        validate_short_text(&self.principal, "principal")?;
        validate_short_text(&self.privacy_scope, "privacy_scope")?;
        validate_short_text(&self.basis_anchor.site_lineage, "basis_anchor.site_lineage")?;
        if contains_secret_marker(self.task_id.as_str()) {
            return Err(DurableTaskError::SecretRejected { field: "task_id" });
        }
        if contains_secret_marker(self.operation_id.as_str()) {
            return Err(DurableTaskError::SecretRejected {
                field: "operation_id",
            });
        }
        for cap in &self.capabilities {
            validate_short_text(cap, "capabilities")?;
        }
        if !valid_sha256_nonzero(self.contract_basis_digest) {
            return Err(DurableTaskError::InvalidInput {
                field: "contract_basis_digest",
            });
        }
        if !valid_sha256_nonzero(self.input_root) {
            return Err(DurableTaskError::InvalidInput {
                field: "input_root",
            });
        }
        self.policy_epochs.validate()?;
        if self.initial_obligations.len() > MAX_OBLIGATIONS_PER_TASK {
            return Err(DurableTaskError::CapacityExceeded(
                "initial obligations exceed MAX_OBLIGATIONS_PER_TASK",
            ));
        }
        let mut seen_ob = BTreeSet::new();
        for ob in &self.initial_obligations {
            if ob.state != ObligationState::Pending {
                return Err(DurableTaskError::InvalidInput {
                    field: "initial_obligations",
                });
            }
            validate_detail_text(&ob.expected_proof, "expected_proof")?;
            if !seen_ob.insert(ob.obligation_id.as_str()) {
                return Err(DurableTaskError::InvalidInput {
                    field: "initial_obligations",
                });
            }
        }
        if self.protected_world_digests.len() > MAX_PROTECTED_WORLDS_PER_TASK {
            return Err(DurableTaskError::CapacityExceeded(
                "protected worlds exceed MAX_PROTECTED_WORLDS_PER_TASK",
            ));
        }
        for w in &self.protected_world_digests {
            if !valid_sha256_nonzero(*w) {
                return Err(DurableTaskError::InvalidInput {
                    field: "protected_world_digests",
                });
            }
        }
        Ok(())
    }
}

/// Materialized durable record of one application-owned task (`FASTMCP_RUST.md §2.6`).
#[derive(Clone, Debug, PartialEq)]
pub struct DurableTaskRecord {
    /// Stable task identifier.
    pub task_id: TaskId,
    /// Idempotency key bound at staging.
    pub idempotency_key: String,
    /// Canonical specification digest for exact idempotent replay detection.
    pub spec_digest: ContentDigest,
    /// Registered `fss/1` agent operation (`AOP-*`).
    pub operation: AgentOperation,
    /// Operation instance identifier.
    pub operation_id: OperationId,
    /// Owning principal label.
    pub principal: String,
    /// Canonical digest over principal, capabilities, and privacy scope.
    pub principal_and_capability_digest: ContentDigest,
    /// Privacy scope of this task.
    pub privacy_scope: String,
    /// Negotiated `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Exact MVCC anchor the task was grounded in.
    pub basis_anchor: LedgerAnchor,
    /// Immutable input specification root digest.
    pub input_root: ContentDigest,
    /// Pinned non-latest policy/schema/model/calibration/adapter epochs.
    pub policy_epochs: TaskPolicyEpochs,
    /// Whether this task performs external/durable effects.
    pub effectful: bool,
    /// Current non-collapsed durable lifecycle state.
    pub state: DurableTaskState,
    /// Orthogonal knowledge state of the task's current conclusions.
    pub knowledge_state: KnowledgeState,
    /// Orthogonal provenance class.
    pub provenance_class: ProvenanceClass,
    /// Orthogonal effect outcome.
    pub effect_outcome: TaskEffectOutcome,
    /// Owned obligations tracked until terminal/reconciled.
    pub owned_obligations: Vec<TaskObligationRecord>,
    /// Latest durable checkpoint, if any.
    pub last_checkpoint: Option<TaskCheckpoint>,
    /// Terminal result or failure/quarantine forensic root digest, if any.
    pub result_or_failure_root: Option<ContentDigest>,
    /// Explicit reconciliation proof digest (only set on `ReconciledTerminal`).
    pub reconciliation_root: Option<ContentDigest>,
    /// Explicit reconciliation disposition (only set on `ReconciledTerminal`).
    pub reconciled_disposition: Option<ReconciledDisposition>,
    /// Monotone resume fence incremented on every process restart recovery.
    pub resume_fence: u64,
    /// Protected high-loss possible-world digests preserved across all projections/restarts.
    pub protected_world_digests: Vec<ContentDigest>,
    /// Immutable multidimensional budget ceiling.
    pub budget_limit: BudgetVector,
    /// Cumulative multidimensional budget spent durably.
    pub budget_spent: BudgetVector,
    /// Current resource pressure derived from budget utilization.
    pub pressure: ResourcePressure,
    /// Timestamp when the task was staged.
    pub created_at: TimestampNs,
    /// Timestamp of the latest durable journal transition.
    pub updated_at: TimestampNs,
    /// Whether this task survived at least one process restart recovery.
    pub recovered_after_restart: bool,
    /// Latest bounded status/reconciliation detail (redacted for narrower privacy scopes).
    pub detail_note: String,
    /// Journal sequence number of the latest durable transition affecting this task.
    pub last_journal_sequence: u64,
}

impl DurableTaskRecord {
    /// Computes the safe retry guidance from current durable state and effect class.
    #[must_use]
    pub const fn safe_retry(&self) -> ResponseSafeRetry {
        match self.state {
            DurableTaskState::Staged | DurableTaskState::Accepted => {
                ResponseSafeRetry::YesSameRequest
            }
            DurableTaskState::Running
            | DurableTaskState::Waiting
            | DurableTaskState::Cancelling => ResponseSafeRetry::No,
            DurableTaskState::Blocked => ResponseSafeRetry::YesAfterRefresh,
            DurableTaskState::Completed | DurableTaskState::ReconciledTerminal => {
                ResponseSafeRetry::NotApplicable
            }
            DurableTaskState::Cancelled | DurableTaskState::Failed => {
                if self.effectful {
                    ResponseSafeRetry::YesAfterRefresh
                } else {
                    ResponseSafeRetry::YesSameRequest
                }
            }
            DurableTaskState::PanickedQuarantined | DurableTaskState::Indeterminate => {
                ResponseSafeRetry::YesAfterReconcile
            }
        }
    }

    /// Computes explicit reconciliation guidance string for operators and agents.
    #[must_use]
    pub fn reconciliation_guidance(&self) -> &'static str {
        match self.state {
            DurableTaskState::Staged => "task staged; await explicit accept or cancel",
            DurableTaskState::Accepted => {
                "task accepted; start execution under current resume_fence"
            }
            DurableTaskState::Running => {
                "task running; observe via wait/projection without duplicate submission"
            }
            DurableTaskState::Waiting => {
                "task parked waiting; observe predicate or issue cooperative cancel"
            }
            DurableTaskState::Blocked => {
                if self.recovered_after_restart {
                    "process restarted; inspect last_checkpoint and resume under incremented resume_fence"
                } else {
                    "task blocked; resolve blocking condition and resume under current resume_fence"
                }
            }
            DurableTaskState::Cancelling => {
                "cancellation draining cooperatively; wait for terminal receipt before retrying"
            }
            DurableTaskState::Completed => "terminal complete; inspect result_or_failure_root",
            DurableTaskState::Cancelled => {
                "terminal cancelled after clean drain; zero leaked obligations"
            }
            DurableTaskState::Failed => {
                "terminal domain failure; inspect result_or_failure_root before refresh"
            }
            DurableTaskState::PanickedQuarantined => {
                "quarantined panic unwind; inspect forensic root and reconcile before retrying"
            }
            DurableTaskState::Indeterminate => {
                "outcome indeterminate; inspect external state and submit reconcile_indeterminate with proof before any retry; never silently resend"
            }
            DurableTaskState::ReconciledTerminal => {
                "reconciled terminally with verified reconciliation_root"
            }
        }
    }

    /// Returns the number of obligations not yet in a verified/cancelled/failed terminal state.
    #[must_use]
    pub fn unresolved_obligation_count(&self) -> usize {
        self.owned_obligations
            .iter()
            .filter(|o| {
                matches!(
                    o.state,
                    ObligationState::Pending | ObligationState::Indeterminate
                )
            })
            .count()
    }
}

/// Compare-and-append durable storage capability for task journal records.
pub trait TaskJournalStore: fmt::Debug + Send + Sync {
    /// Current verified journal head pin, or `None` if empty.
    fn head(&self) -> Option<TaskJournalPin>;
    /// Complete ordered list of committed canonical record payloads.
    fn records(&self) -> &[Vec<u8>];
    /// Whether `pin` exists in the verified journal chain.
    fn contains(&self, pin: TaskJournalPin) -> bool;
    /// Append one canonical record only if head still matches `expected`.
    /// Any ambiguous storage failure must return `Err(DurableTaskError::JournalPoisoned)`.
    fn append(
        &mut self,
        expected: Option<TaskJournalPin>,
        record_bytes: &[u8],
        record_digest: ContentDigest,
    ) -> Result<TaskJournalPin, DurableTaskError>;
}

/// Deterministic in-memory durable task journal suitable for reference execution and replay tests.
#[derive(Clone, Debug, Default)]
pub struct InMemoryTaskJournal {
    records: Vec<Vec<u8>>,
    pins: Vec<TaskJournalPin>,
    poisoned: bool,
}

impl InMemoryTaskJournal {
    /// Creates an empty in-memory task journal.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a cold-reopenable snapshot clone (clearing transient writer poison flags,
    /// simulating a fresh process reopening the persisted journal bytes on disk).
    #[must_use]
    pub fn clone_for_cold_reopen(&self) -> Self {
        Self {
            records: self.records.clone(),
            pins: self.pins.clone(),
            poisoned: false,
        }
    }

    /// Injects raw bytes directly into the journal (for corruption/truncation fault tests).
    pub fn inject_raw_record_for_test(&mut self, bytes: Vec<u8>) {
        let seq = (self.records.len() + 1) as u64;
        let digest = ContentDigest::sha256(&bytes);
        self.records.push(bytes);
        self.pins.push(TaskJournalPin {
            sequence: seq,
            record_digest: digest,
        });
    }

    /// Truncates the last record to simulate a torn/rolled-back journal (for fault tests).
    pub fn truncate_to_for_test(&mut self, len: usize) {
        self.records.truncate(len);
        self.pins.truncate(len);
    }

    /// Mutates one byte in a committed record to simulate storage bit-rot/tampering.
    pub fn corrupt_byte_for_test(&mut self, record_index: usize, byte_index: usize) {
        if let Some(rec) = self.records.get_mut(record_index)
            && let Some(b) = rec.get_mut(byte_index)
        {
            *b ^= 0xff;
        }
    }
}

impl TaskJournalStore for InMemoryTaskJournal {
    fn head(&self) -> Option<TaskJournalPin> {
        self.pins.last().copied()
    }

    fn records(&self) -> &[Vec<u8>] {
        &self.records
    }

    fn contains(&self, pin: TaskJournalPin) -> bool {
        self.pins.contains(&pin)
    }

    fn append(
        &mut self,
        expected: Option<TaskJournalPin>,
        record_bytes: &[u8],
        record_digest: ContentDigest,
    ) -> Result<TaskJournalPin, DurableTaskError> {
        if self.poisoned {
            return Err(DurableTaskError::JournalPoisoned);
        }
        if self.head() != expected {
            return Err(DurableTaskError::StorageError(
                "compare-and-append head mismatch".to_owned(),
            ));
        }
        if record_bytes.len() > MAX_TASK_RECORD_BYTES {
            return Err(DurableTaskError::CapacityExceeded(
                "record exceeds MAX_TASK_RECORD_BYTES",
            ));
        }
        if self.records.len() >= MAX_TASK_HISTORY_RECORDS {
            return Err(DurableTaskError::CapacityExceeded(
                "journal history exceeds MAX_TASK_HISTORY_RECORDS",
            ));
        }
        let next_seq = expected.map_or(1, |p| p.sequence + 1);
        let pin = TaskJournalPin {
            sequence: next_seq,
            record_digest,
        };
        self.records.push(record_bytes.to_vec());
        self.pins.push(pin);
        Ok(pin)
    }
}

/// Fault-injecting wrapper over [`InMemoryTaskJournal`] to test clean write failure and
/// ambiguous-write poisoning (committed-before-error vs lost-before-error).
#[derive(Clone, Debug)]
pub struct FaultInjectingTaskJournal {
    inner: InMemoryTaskJournal,
    fail_next_clean: bool,
    fail_next_ambiguous_after_commit: bool,
    fail_next_ambiguous_before_commit: bool,
}

impl FaultInjectingTaskJournal {
    /// Wraps an existing in-memory journal.
    #[must_use]
    pub fn new(inner: InMemoryTaskJournal) -> Self {
        Self {
            inner,
            fail_next_clean: false,
            fail_next_ambiguous_after_commit: false,
            fail_next_ambiguous_before_commit: false,
        }
    }

    /// Arms a clean pre-write refusal on the next append.
    pub fn arm_clean_write_failure(&mut self) {
        self.fail_next_clean = true;
    }

    /// Arms an ambiguous failure where the bytes DID reach storage before the I/O error surfaced.
    pub fn arm_ambiguous_after_commit(&mut self) {
        self.fail_next_ambiguous_after_commit = true;
    }

    /// Arms an ambiguous failure where the bytes did NOT reach storage before the I/O error surfaced.
    pub fn arm_ambiguous_before_commit(&mut self) {
        self.fail_next_ambiguous_before_commit = true;
    }

    /// Extracts a cold-reopen snapshot of the underlying persisted bytes.
    #[must_use]
    pub fn clone_for_cold_reopen(&self) -> InMemoryTaskJournal {
        self.inner.clone_for_cold_reopen()
    }
}

impl TaskJournalStore for FaultInjectingTaskJournal {
    fn head(&self) -> Option<TaskJournalPin> {
        self.inner.head()
    }

    fn records(&self) -> &[Vec<u8>] {
        self.inner.records()
    }

    fn contains(&self, pin: TaskJournalPin) -> bool {
        self.inner.contains(pin)
    }

    fn append(
        &mut self,
        expected: Option<TaskJournalPin>,
        record_bytes: &[u8],
        record_digest: ContentDigest,
    ) -> Result<TaskJournalPin, DurableTaskError> {
        if self.inner.poisoned {
            return Err(DurableTaskError::JournalPoisoned);
        }
        if self.fail_next_clean {
            self.fail_next_clean = false;
            return Err(DurableTaskError::StorageError(
                "injected clean pre-write storage refusal".to_owned(),
            ));
        }
        if self.fail_next_ambiguous_after_commit {
            self.fail_next_ambiguous_after_commit = false;
            let _ = self.inner.append(expected, record_bytes, record_digest)?;
            self.inner.poisoned = true;
            return Err(DurableTaskError::JournalPoisoned);
        }
        if self.fail_next_ambiguous_before_commit {
            self.fail_next_ambiguous_before_commit = false;
            self.inner.poisoned = true;
            return Err(DurableTaskError::JournalPoisoned);
        }
        self.inner.append(expected, record_bytes, record_digest)
    }
}

/// Internal canonical journal event payload.
#[derive(Clone, Debug, PartialEq)]
enum TaskJournalEvent {
    Staged {
        spec: Box<DurableTaskSpec>,
        created_at: TimestampNs,
        detail_note: String,
    },
    Accepted {
        task_id: TaskId,
        expected_fence: u64,
        at: TimestampNs,
        detail_note: String,
    },
    Started {
        task_id: TaskId,
        expected_fence: u64,
        at: TimestampNs,
        detail_note: String,
    },
    Checkpointed {
        task_id: TaskId,
        expected_fence: u64,
        checkpoint: TaskCheckpoint,
        budget_delta: BudgetVector,
    },
    Waiting {
        task_id: TaskId,
        expected_fence: u64,
        at: TimestampNs,
        reason: String,
    },
    Blocked {
        task_id: TaskId,
        expected_fence: u64,
        at: TimestampNs,
        reason: String,
    },
    ObligationUpdated {
        task_id: TaskId,
        expected_fence: u64,
        obligation_id: ObligationId,
        new_state: ObligationState,
        proof_digest: Option<ContentDigest>,
        at: TimestampNs,
    },
    CancelRequested {
        task_id: TaskId,
        expected_fence: u64,
        at: TimestampNs,
        reason: String,
    },
    CancelDrained {
        task_id: TaskId,
        expected_fence: u64,
        at: TimestampNs,
        cooperative: bool,
        reason: String,
    },
    Completed {
        task_id: TaskId,
        expected_fence: u64,
        at: TimestampNs,
        result_root: ContentDigest,
        knowledge_state: KnowledgeState,
        detail_note: String,
    },
    Failed {
        task_id: TaskId,
        expected_fence: u64,
        at: TimestampNs,
        failure_root: ContentDigest,
        panic_quarantined: bool,
        reason: String,
    },
    MarkedIndeterminate {
        task_id: TaskId,
        expected_fence: u64,
        at: TimestampNs,
        reason: String,
    },
    Reconciled {
        task_id: TaskId,
        expected_fence: u64,
        at: TimestampNs,
        disposition: ReconciledDisposition,
        reconciliation_root: ContentDigest,
        reason: String,
    },
    RestartRecovered {
        reopen_at: TimestampNs,
        new_global_fence: u64,
    },
}

#[derive(Clone, Debug, PartialEq)]
struct TaskJournalEntry {
    sequence: u64,
    previous_digest: ContentDigest,
    event: TaskJournalEvent,
}

impl TaskJournalEntry {
    fn encode_bytes(&self) -> Result<Vec<u8>, DurableTaskError> {
        let mut e = CanonicalEncoder::new();
        e.text(MCP_DURABLE_TASK_RECORD_DOMAIN);
        e.u32(MCP_TASK_JOURNAL_FORMAT_VERSION);
        e.u64(self.sequence);
        e.digest(self.previous_digest);
        encode_event(&mut e, &self.event);
        let bytes = e
            .finish_checked()
            .map_err(|_| DurableTaskError::CorruptJournal("canonical encoding failed"))?;
        if bytes.len() > MAX_TASK_RECORD_BYTES {
            return Err(DurableTaskError::CapacityExceeded(
                "serialized journal record exceeds MAX_TASK_RECORD_BYTES",
            ));
        }
        Ok(bytes)
    }

    fn decode_bytes(bytes: &[u8]) -> Result<Self, DurableTaskError> {
        if bytes.len() > MAX_TASK_RECORD_BYTES {
            return Err(DurableTaskError::CorruptJournal(
                "journal record exceeds MAX_TASK_RECORD_BYTES",
            ));
        }
        let bad = |_| DurableTaskError::CorruptJournal("failed decoding journal header");
        let mut d = CanonicalDecoder::new(bytes);
        if d.text().map_err(bad)? != MCP_DURABLE_TASK_RECORD_DOMAIN {
            return Err(DurableTaskError::CorruptJournal("domain tag mismatch"));
        }
        if d.u32().map_err(bad)? != MCP_TASK_JOURNAL_FORMAT_VERSION {
            return Err(DurableTaskError::CorruptJournal(
                "unsupported journal format version",
            ));
        }
        let sequence = d.u64().map_err(bad)?;
        if sequence == 0 {
            return Err(DurableTaskError::CorruptJournal("zero sequence in journal"));
        }
        let previous_digest = d.digest().map_err(bad)?;
        let event = decode_event(&mut d)?;
        d.ensure_finished()
            .map_err(|_| DurableTaskError::CorruptJournal("trailing bytes in journal record"))?;
        let entry = Self {
            sequence,
            previous_digest,
            event,
        };
        if entry.encode_bytes()? != bytes {
            return Err(DurableTaskError::CorruptJournal(
                "non-canonical journal record encoding",
            ));
        }
        Ok(entry)
    }
}

/// Application-owned durable task ledger (`FASTMCP_RUST.md §2.6`, `FSS-178`).
#[derive(Debug)]
pub struct DurableTaskLedger<S: TaskJournalStore> {
    store: S,
    tasks: BTreeMap<TaskId, DurableTaskRecord>,
    idempotency_index: BTreeMap<String, TaskId>,
    global_resume_fence: u64,
    last_sequence: u64,
    last_record_digest: ContentDigest,
    poisoned: bool,
}

impl<S: TaskJournalStore> DurableTaskLedger<S> {
    /// Creates a fresh empty durable task ledger over an empty [`TaskJournalStore`].
    pub fn new(store: S) -> Result<Self, DurableTaskError> {
        if store.head().is_some() || !store.records().is_empty() {
            return Err(DurableTaskError::CorruptJournal(
                "new ledger requires an empty journal; use reopen() for existing history",
            ));
        }
        Ok(Self {
            store,
            tasks: BTreeMap::new(),
            idempotency_index: BTreeMap::new(),
            global_resume_fence: 1,
            last_sequence: 0,
            last_record_digest: genesis_chain_digest(),
            poisoned: false,
        })
    }

    /// Cold reopen and full cryptographic replay of a persisted [`TaskJournalStore`].
    ///
    /// - Verifies every record from genesis (domain, version, sequence, hash chain, canonical bytes,
    ///   and state-machine legality).
    /// - Verifies `expected_min_pin` is present in the recovered chain (fail-closed rollback detection).
    /// - Advances `global_resume_fence` and persists a `RestartRecovered` barrier record so stale
    ///   pre-crash writers are rejected and interrupted in-flight tasks transition deterministically:
    ///   effectful `Running`/`Cancelling` tasks with unresolved obligations become `Indeterminate`;
    ///   pure read-only `Running` tasks become `Blocked` resumable from `last_checkpoint`.
    pub fn reopen(
        store: S,
        expected_min_pin: Option<TaskJournalPin>,
        reopen_at: TimestampNs,
    ) -> Result<Self, DurableTaskError> {
        if let Some(pin) = expected_min_pin
            && !store.contains(pin)
        {
            return Err(DurableTaskError::PinMismatch);
        }
        let raw_records: Vec<Vec<u8>> = store.records().to_vec();
        if raw_records.len() > MAX_TASK_HISTORY_RECORDS {
            return Err(DurableTaskError::CorruptJournal(
                "journal history exceeds MAX_TASK_HISTORY_RECORDS",
            ));
        }

        let mut ledger = Self {
            store,
            tasks: BTreeMap::new(),
            idempotency_index: BTreeMap::new(),
            global_resume_fence: 1,
            last_sequence: 0,
            last_record_digest: genesis_chain_digest(),
            poisoned: false,
        };

        for (idx, bytes) in raw_records.iter().enumerate() {
            let expected_seq = (idx + 1) as u64;
            let entry = TaskJournalEntry::decode_bytes(bytes)?;
            if entry.sequence != expected_seq {
                return Err(DurableTaskError::CorruptJournal(
                    "non-contiguous record sequence",
                ));
            }
            if entry.previous_digest != ledger.last_record_digest {
                return Err(DurableTaskError::CorruptJournal("hash chain link mismatch"));
            }
            let digest = ContentDigest::sha256(bytes);
            ledger.apply_event(&entry.event, entry.sequence)?;
            ledger.last_sequence = entry.sequence;
            ledger.last_record_digest = digest;
        }

        // Verify store head agrees with our replayed tail.
        match (ledger.last_sequence, ledger.store.head()) {
            (0, None) => {}
            (seq, Some(pin))
                if pin.sequence == seq && pin.record_digest == ledger.last_record_digest => {}
            _ => {
                return Err(DurableTaskError::CorruptJournal(
                    "store head pin disagrees with replayed journal bytes",
                ));
            }
        }

        // If any non-terminal tasks exist, bump the global resume fence and persist a recovery barrier.
        let has_non_terminal = ledger.tasks.values().any(|t| !t.state.is_terminal());
        if has_non_terminal {
            let next_fence = ledger.global_resume_fence.saturating_add(1);
            ledger.commit_event(TaskJournalEvent::RestartRecovered {
                reopen_at,
                new_global_fence: next_fence,
            })?;
        }

        Ok(ledger)
    }

    /// Current verified journal head pin, if any record has been committed.
    #[must_use]
    pub fn head_pin(&self) -> Option<TaskJournalPin> {
        self.store.head()
    }

    /// Current authoritative global resume fence.
    #[must_use]
    pub const fn current_resume_fence(&self) -> u64 {
        self.global_resume_fence
    }

    /// Returns `true` if the writer has been poisoned by an ambiguous journal write.
    #[must_use]
    pub const fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Read-only access to the underlying journal store (for cold-reopen snapshot testing).
    #[must_use]
    pub fn store(&self) -> &S {
        &self.store
    }

    /// Mutable access to the underlying journal store (for test fault injection).
    pub fn store_mut(&mut self) -> &mut S {
        &mut self.store
    }

    /// Looks up a durable task record by ID.
    #[must_use]
    pub fn get_task(&self, task_id: &TaskId) -> Option<&DurableTaskRecord> {
        self.tasks.get(task_id)
    }

    /// Looks up a durable task record by its idempotency key.
    #[must_use]
    pub fn get_by_idempotency_key(&self, key: &str) -> Option<&DurableTaskRecord> {
        self.idempotency_index
            .get(key)
            .and_then(|id| self.tasks.get(id))
    }

    /// Returns all tracked durable tasks in canonical `TaskId` order.
    pub fn tasks(&self) -> impl Iterator<Item = &DurableTaskRecord> {
        self.tasks.values()
    }

    /// Stages a new durable task. Exact duplicate `idempotency_key` + matching specification is
    /// idempotent (returns existing task without writing a duplicate record); mismatched payload
    /// refuses fail-closed with [`DurableTaskError::IdempotencyConflict`].
    pub fn stage_task(
        &mut self,
        spec: DurableTaskSpec,
        created_at: TimestampNs,
        detail_note: impl Into<String>,
    ) -> Result<&DurableTaskRecord, DurableTaskError> {
        self.require_unpoisoned()?;
        spec.validate()?;
        let detail_note = detail_note.into();
        validate_detail_text(&detail_note, "detail_note")?;
        let spec_digest = spec.specification_digest();

        if let Some(existing_id) = self.idempotency_index.get(&spec.idempotency_key) {
            let existing = self
                .tasks
                .get(existing_id)
                .ok_or(DurableTaskError::CorruptJournal(
                    "dangling idempotency index",
                ))?;
            if existing.spec_digest == spec_digest && existing.task_id == spec.task_id {
                return Ok(existing);
            }
            return Err(DurableTaskError::IdempotencyConflict);
        }
        if self.tasks.contains_key(&spec.task_id) {
            return Err(DurableTaskError::DuplicateTaskId);
        }
        if self.tasks.len() >= MAX_TRACKED_DURABLE_TASKS {
            return Err(DurableTaskError::CapacityExceeded(
                "durable task ledger reached MAX_TRACKED_DURABLE_TASKS",
            ));
        }

        let task_id = spec.task_id.clone();
        self.commit_event(TaskJournalEvent::Staged {
            spec: Box::new(spec),
            created_at,
            detail_note,
        })?;
        self.tasks
            .get(&task_id)
            .ok_or(DurableTaskError::CorruptJournal("staged task missing"))
    }

    /// Accepts a `Staged` task under the current `resume_fence` and matching `ContractBasis`.
    pub fn accept_task(
        &mut self,
        task_id: &TaskId,
        expected_fence: u64,
        expected_contract_basis: ContentDigest,
        at: TimestampNs,
        detail_note: impl Into<String>,
    ) -> Result<&DurableTaskRecord, DurableTaskError> {
        self.require_unpoisoned()?;
        let detail_note = detail_note.into();
        validate_detail_text(&detail_note, "detail_note")?;
        let task =
            self.require_task_with_fence(task_id, expected_fence, expected_contract_basis, at)?;
        if task.state != DurableTaskState::Staged {
            return Err(DurableTaskError::InvalidTransition {
                from: task.state,
                action: "accept_task",
            });
        }
        self.commit_event(TaskJournalEvent::Accepted {
            task_id: task_id.clone(),
            expected_fence,
            at,
            detail_note,
        })?;
        self.tasks.get(task_id).ok_or(DurableTaskError::NotFound)
    }

    /// Starts or resumes an `Accepted`, `Waiting`, or `Blocked` task under the current `resume_fence`.
    pub fn start_task(
        &mut self,
        task_id: &TaskId,
        expected_fence: u64,
        expected_contract_basis: ContentDigest,
        at: TimestampNs,
        detail_note: impl Into<String>,
    ) -> Result<&DurableTaskRecord, DurableTaskError> {
        self.require_unpoisoned()?;
        let detail_note = detail_note.into();
        validate_detail_text(&detail_note, "detail_note")?;
        let task =
            self.require_task_with_fence(task_id, expected_fence, expected_contract_basis, at)?;
        if !matches!(
            task.state,
            DurableTaskState::Accepted | DurableTaskState::Waiting | DurableTaskState::Blocked
        ) {
            return Err(DurableTaskError::InvalidTransition {
                from: task.state,
                action: "start_task",
            });
        }
        self.commit_event(TaskJournalEvent::Started {
            task_id: task_id.clone(),
            expected_fence,
            at,
            detail_note,
        })?;
        self.tasks.get(task_id).ok_or(DurableTaskError::NotFound)
    }

    /// Persists a durable checkpoint and charges multidimensional work against `budget_limit`.
    pub fn record_checkpoint(
        &mut self,
        task_id: &TaskId,
        expected_fence: u64,
        expected_contract_basis: ContentDigest,
        checkpoint: TaskCheckpoint,
        budget_delta: BudgetVector,
    ) -> Result<&DurableTaskRecord, DurableTaskError> {
        self.require_unpoisoned()?;
        validate_short_text(&checkpoint.stage_label, "stage_label")?;
        if checkpoint.checkpoint_sequence == 0
            || !valid_sha256_nonzero(checkpoint.checkpoint_digest)
        {
            return Err(DurableTaskError::InvalidInput {
                field: "checkpoint",
            });
        }
        if let Some(total) = checkpoint.total_units
            && checkpoint.completed_units > total
        {
            return Err(DurableTaskError::InvalidInput {
                field: "completed_units",
            });
        }
        let task = self.require_task_with_fence(
            task_id,
            expected_fence,
            expected_contract_basis,
            checkpoint.committed_at,
        )?;
        if task.state != DurableTaskState::Running {
            return Err(DurableTaskError::InvalidTransition {
                from: task.state,
                action: "record_checkpoint",
            });
        }
        if let Some(prev) = &task.last_checkpoint
            && (checkpoint.checkpoint_sequence <= prev.checkpoint_sequence
                || checkpoint.completed_units < prev.completed_units)
        {
            return Err(DurableTaskError::InvalidInput {
                field: "checkpoint_sequence",
            });
        }
        // Validate all 11 budget dimensions (9 discrete + 2 continuous) atomically.
        let _ = spend_task_budget(&task.budget_limit, &task.budget_spent, &budget_delta)?;
        self.commit_event(TaskJournalEvent::Checkpointed {
            task_id: task_id.clone(),
            expected_fence,
            checkpoint,
            budget_delta,
        })?;
        self.tasks.get(task_id).ok_or(DurableTaskError::NotFound)
    }

    /// Parks a `Running` task in explicit `Waiting` state.
    pub fn mark_waiting(
        &mut self,
        task_id: &TaskId,
        expected_fence: u64,
        expected_contract_basis: ContentDigest,
        at: TimestampNs,
        reason: impl Into<String>,
    ) -> Result<&DurableTaskRecord, DurableTaskError> {
        self.require_unpoisoned()?;
        let reason = reason.into();
        validate_detail_text(&reason, "reason")?;
        let task =
            self.require_task_with_fence(task_id, expected_fence, expected_contract_basis, at)?;
        if task.state != DurableTaskState::Running {
            return Err(DurableTaskError::InvalidTransition {
                from: task.state,
                action: "mark_waiting",
            });
        }
        self.commit_event(TaskJournalEvent::Waiting {
            task_id: task_id.clone(),
            expected_fence,
            at,
            reason,
        })?;
        self.tasks.get(task_id).ok_or(DurableTaskError::NotFound)
    }

    /// Moves a `Running` or `Waiting` task to explicit `Blocked` state.
    pub fn mark_blocked(
        &mut self,
        task_id: &TaskId,
        expected_fence: u64,
        expected_contract_basis: ContentDigest,
        at: TimestampNs,
        reason: impl Into<String>,
    ) -> Result<&DurableTaskRecord, DurableTaskError> {
        self.require_unpoisoned()?;
        let reason = reason.into();
        validate_detail_text(&reason, "reason")?;
        let task =
            self.require_task_with_fence(task_id, expected_fence, expected_contract_basis, at)?;
        if !matches!(
            task.state,
            DurableTaskState::Running | DurableTaskState::Waiting
        ) {
            return Err(DurableTaskError::InvalidTransition {
                from: task.state,
                action: "mark_blocked",
            });
        }
        self.commit_event(TaskJournalEvent::Blocked {
            task_id: task_id.clone(),
            expected_fence,
            at,
            reason,
        })?;
        self.tasks.get(task_id).ok_or(DurableTaskError::NotFound)
    }

    /// Updates one owned obligation on an active or cancelling task with an optional proof digest.
    #[allow(clippy::too_many_arguments)]
    pub fn update_obligation(
        &mut self,
        task_id: &TaskId,
        expected_fence: u64,
        expected_contract_basis: ContentDigest,
        obligation_id: &ObligationId,
        new_state: ObligationState,
        proof_digest: Option<ContentDigest>,
        at: TimestampNs,
    ) -> Result<&DurableTaskRecord, DurableTaskError> {
        self.require_unpoisoned()?;
        if new_state == ObligationState::Verified && !proof_digest.is_some_and(valid_sha256_nonzero)
        {
            return Err(DurableTaskError::InvalidInput {
                field: "proof_digest",
            });
        }
        if let Some(d) = proof_digest
            && !valid_sha256_nonzero(d)
        {
            return Err(DurableTaskError::InvalidInput {
                field: "proof_digest",
            });
        }
        let task =
            self.require_task_with_fence(task_id, expected_fence, expected_contract_basis, at)?;
        if task.state.is_terminal() {
            return Err(DurableTaskError::InvalidTransition {
                from: task.state,
                action: "update_obligation",
            });
        }
        let Some(ob) = task
            .owned_obligations
            .iter()
            .find(|o| &o.obligation_id == obligation_id)
        else {
            return Err(DurableTaskError::UnknownObligation);
        };
        if matches!(
            ob.state,
            ObligationState::Verified | ObligationState::Failed | ObligationState::Cancelled
        ) {
            return Err(DurableTaskError::InvalidTransition {
                from: task.state,
                action: "update_obligation_terminal",
            });
        }
        self.commit_event(TaskJournalEvent::ObligationUpdated {
            task_id: task_id.clone(),
            expected_fence,
            obligation_id: obligation_id.clone(),
            new_state,
            proof_digest,
            at,
        })?;
        self.tasks.get(task_id).ok_or(DurableTaskError::NotFound)
    }

    /// Requests cooperative cancellation of a non-terminal task.
    ///
    /// - If `Staged` (zero work started), transitions immediately to terminal `Cancelled`.
    /// - Otherwise transitions to `Cancelling` (requiring an explicit `finish_cancel_drain` step so
    ///   cancellation never silently detaches active work).
    pub fn request_cancel(
        &mut self,
        task_id: &TaskId,
        expected_fence: u64,
        expected_contract_basis: ContentDigest,
        at: TimestampNs,
        reason: impl Into<String>,
    ) -> Result<&DurableTaskRecord, DurableTaskError> {
        self.require_unpoisoned()?;
        let reason = reason.into();
        validate_detail_text(&reason, "reason")?;
        let task =
            self.require_task_with_fence(task_id, expected_fence, expected_contract_basis, at)?;
        if task.state.is_terminal() || task.state == DurableTaskState::Indeterminate {
            return Err(DurableTaskError::InvalidTransition {
                from: task.state,
                action: "request_cancel",
            });
        }
        if task.state == DurableTaskState::Cancelling {
            return self.tasks.get(task_id).ok_or(DurableTaskError::NotFound);
        }
        self.commit_event(TaskJournalEvent::CancelRequested {
            task_id: task_id.clone(),
            expected_fence,
            at,
            reason,
        })?;
        self.tasks.get(task_id).ok_or(DurableTaskError::NotFound)
    }

    /// Finalizes a `Cancelling` task after draining.
    ///
    /// - `cooperative = true`: seals terminal `Cancelled` (`CancelOutcome::Cancelled`) and cancels
    ///   remaining pending obligations.
    /// - `cooperative = false` (drain timed out or external side effect ambiguous): seals
    ///   `Indeterminate` (`CancelOutcome::Indeterminate`), marks pending obligations `Indeterminate`,
    ///   and requires explicit reconciliation before any retry.
    pub fn finish_cancel_drain(
        &mut self,
        task_id: &TaskId,
        expected_fence: u64,
        expected_contract_basis: ContentDigest,
        at: TimestampNs,
        cooperative: bool,
        reason: impl Into<String>,
    ) -> Result<(CancelOutcome, &DurableTaskRecord), DurableTaskError> {
        self.require_unpoisoned()?;
        let reason = reason.into();
        validate_detail_text(&reason, "reason")?;
        let task =
            self.require_task_with_fence(task_id, expected_fence, expected_contract_basis, at)?;
        if task.state != DurableTaskState::Cancelling {
            return Err(DurableTaskError::InvalidTransition {
                from: task.state,
                action: "finish_cancel_drain",
            });
        }
        let outcome = if cooperative {
            CancelOutcome::Cancelled
        } else {
            CancelOutcome::Indeterminate {
                reason: reason.clone(),
            }
        };
        self.commit_event(TaskJournalEvent::CancelDrained {
            task_id: task_id.clone(),
            expected_fence,
            at,
            cooperative,
            reason,
        })?;
        let rec = self.tasks.get(task_id).ok_or(DurableTaskError::NotFound)?;
        Ok((outcome, rec))
    }

    /// Completes a `Running` task once all owned obligations are `ObligationState::Verified`.
    #[allow(clippy::too_many_arguments)]
    pub fn complete_task(
        &mut self,
        task_id: &TaskId,
        expected_fence: u64,
        expected_contract_basis: ContentDigest,
        at: TimestampNs,
        result_root: ContentDigest,
        knowledge_state: KnowledgeState,
        detail_note: impl Into<String>,
    ) -> Result<&DurableTaskRecord, DurableTaskError> {
        self.require_unpoisoned()?;
        let detail_note = detail_note.into();
        validate_detail_text(&detail_note, "detail_note")?;
        if !valid_sha256_nonzero(result_root) {
            return Err(DurableTaskError::InvalidInput {
                field: "result_root",
            });
        }
        let task =
            self.require_task_with_fence(task_id, expected_fence, expected_contract_basis, at)?;
        if task.state != DurableTaskState::Running {
            return Err(DurableTaskError::InvalidTransition {
                from: task.state,
                action: "complete_task",
            });
        }
        let unverified = task
            .owned_obligations
            .iter()
            .filter(|o| o.state != ObligationState::Verified)
            .count();
        if unverified > 0 {
            return Err(DurableTaskError::ObligationsNotTerminal {
                remaining: unverified,
            });
        }
        self.commit_event(TaskJournalEvent::Completed {
            task_id: task_id.clone(),
            expected_fence,
            at,
            result_root,
            knowledge_state,
            detail_note,
        })?;
        self.tasks.get(task_id).ok_or(DurableTaskError::NotFound)
    }

    /// Records a terminal domain failure (`panic_quarantined = false`) or quarantined panic unwind
    /// (`panic_quarantined = true`) with a forensic root digest.
    #[allow(clippy::too_many_arguments)]
    pub fn fail_task(
        &mut self,
        task_id: &TaskId,
        expected_fence: u64,
        expected_contract_basis: ContentDigest,
        at: TimestampNs,
        failure_root: ContentDigest,
        panic_quarantined: bool,
        reason: impl Into<String>,
    ) -> Result<&DurableTaskRecord, DurableTaskError> {
        self.require_unpoisoned()?;
        let reason = reason.into();
        validate_detail_text(&reason, "reason")?;
        if !valid_sha256_nonzero(failure_root) {
            return Err(DurableTaskError::InvalidInput {
                field: "failure_root",
            });
        }
        let task =
            self.require_task_with_fence(task_id, expected_fence, expected_contract_basis, at)?;
        if !matches!(
            task.state,
            DurableTaskState::Accepted
                | DurableTaskState::Running
                | DurableTaskState::Waiting
                | DurableTaskState::Blocked
                | DurableTaskState::Cancelling
        ) {
            return Err(DurableTaskError::InvalidTransition {
                from: task.state,
                action: "fail_task",
            });
        }
        self.commit_event(TaskJournalEvent::Failed {
            task_id: task_id.clone(),
            expected_fence,
            at,
            failure_root,
            panic_quarantined,
            reason,
        })?;
        self.tasks.get(task_id).ok_or(DurableTaskError::NotFound)
    }

    /// Explicitly transitions an active task to `Indeterminate` (for example after a lost external
    /// acknowledgement or unverified side effect).
    pub fn mark_indeterminate(
        &mut self,
        task_id: &TaskId,
        expected_fence: u64,
        expected_contract_basis: ContentDigest,
        at: TimestampNs,
        reason: impl Into<String>,
    ) -> Result<&DurableTaskRecord, DurableTaskError> {
        self.require_unpoisoned()?;
        let reason = reason.into();
        validate_detail_text(&reason, "reason")?;
        let task =
            self.require_task_with_fence(task_id, expected_fence, expected_contract_basis, at)?;
        if !matches!(
            task.state,
            DurableTaskState::Running
                | DurableTaskState::Waiting
                | DurableTaskState::Blocked
                | DurableTaskState::Cancelling
        ) {
            return Err(DurableTaskError::InvalidTransition {
                from: task.state,
                action: "mark_indeterminate",
            });
        }
        self.commit_event(TaskJournalEvent::MarkedIndeterminate {
            task_id: task_id.clone(),
            expected_fence,
            at,
            reason,
        })?;
        self.tasks.get(task_id).ok_or(DurableTaskError::NotFound)
    }

    /// Resolves an `Indeterminate` task to `ReconciledTerminal` with explicit proof and disposition.
    #[allow(clippy::too_many_arguments)]
    pub fn reconcile_indeterminate(
        &mut self,
        task_id: &TaskId,
        expected_fence: u64,
        expected_contract_basis: ContentDigest,
        at: TimestampNs,
        disposition: ReconciledDisposition,
        reconciliation_root: ContentDigest,
        reason: impl Into<String>,
    ) -> Result<&DurableTaskRecord, DurableTaskError> {
        self.require_unpoisoned()?;
        let reason = reason.into();
        validate_detail_text(&reason, "reason")?;
        if !valid_sha256_nonzero(reconciliation_root) {
            return Err(DurableTaskError::InvalidInput {
                field: "reconciliation_root",
            });
        }
        let task =
            self.require_task_with_fence(task_id, expected_fence, expected_contract_basis, at)?;
        if task.state != DurableTaskState::Indeterminate {
            return Err(DurableTaskError::InvalidTransition {
                from: task.state,
                action: "reconcile_indeterminate",
            });
        }
        self.commit_event(TaskJournalEvent::Reconciled {
            task_id: task_id.clone(),
            expected_fence,
            at,
            disposition,
            reconciliation_root,
            reason,
        })?;
        self.tasks.get(task_id).ok_or(DurableTaskError::NotFound)
    }

    fn require_unpoisoned(&self) -> Result<(), DurableTaskError> {
        if self.poisoned {
            return Err(DurableTaskError::JournalPoisoned);
        }
        Ok(())
    }

    fn require_task_with_fence(
        &self,
        task_id: &TaskId,
        expected_fence: u64,
        expected_contract_basis: ContentDigest,
        at: TimestampNs,
    ) -> Result<&DurableTaskRecord, DurableTaskError> {
        let task = self.tasks.get(task_id).ok_or(DurableTaskError::NotFound)?;
        if task.contract_basis_digest != expected_contract_basis {
            return Err(DurableTaskError::StaleContractBasis);
        }
        if task.resume_fence != expected_fence {
            return Err(DurableTaskError::StaleResumeFence {
                expected: task.resume_fence,
                provided: expected_fence,
            });
        }
        if at < task.updated_at {
            return Err(DurableTaskError::ClockRegression {
                previous: task.updated_at,
                observed: at,
            });
        }
        Ok(task)
    }

    fn commit_event(
        &mut self,
        event: TaskJournalEvent,
    ) -> Result<TaskJournalPin, DurableTaskError> {
        let next_seq = self.last_sequence + 1;
        let entry = TaskJournalEntry {
            sequence: next_seq,
            previous_digest: self.last_record_digest,
            event,
        };
        let bytes = entry.encode_bytes()?;
        let digest = ContentDigest::sha256(&bytes);
        let expected_head = self.store.head();
        let pin = match self.store.append(expected_head, &bytes, digest) {
            Ok(pin) => pin,
            Err(DurableTaskError::JournalPoisoned) => {
                self.poisoned = true;
                return Err(DurableTaskError::JournalPoisoned);
            }
            Err(err) => return Err(err),
        };
        self.apply_event(&entry.event, entry.sequence)?;
        self.last_sequence = entry.sequence;
        self.last_record_digest = digest;
        Ok(pin)
    }

    fn apply_event(
        &mut self,
        event: &TaskJournalEvent,
        sequence: u64,
    ) -> Result<(), DurableTaskError> {
        match event {
            TaskJournalEvent::Staged {
                spec,
                created_at,
                detail_note,
            } => {
                if self.tasks.contains_key(&spec.task_id)
                    || self.idempotency_index.contains_key(&spec.idempotency_key)
                {
                    return Err(DurableTaskError::CorruptJournal(
                        "duplicate task_id or idempotency_key in journal replay",
                    ));
                }
                let mut protected = spec.protected_world_digests.clone();
                protected.sort_by_key(|d| d.bytes());
                let record = DurableTaskRecord {
                    task_id: spec.task_id.clone(),
                    idempotency_key: spec.idempotency_key.clone(),
                    spec_digest: spec.specification_digest(),
                    operation: spec.operation,
                    operation_id: spec.operation_id.clone(),
                    principal: spec.principal.clone(),
                    principal_and_capability_digest: spec.principal_and_capability_digest(),
                    privacy_scope: spec.privacy_scope.clone(),
                    contract_basis_digest: spec.contract_basis_digest,
                    basis_anchor: spec.basis_anchor.clone(),
                    input_root: spec.input_root,
                    policy_epochs: spec.policy_epochs,
                    effectful: spec.effectful,
                    state: DurableTaskState::Staged,
                    knowledge_state: KnowledgeState::Unknown,
                    provenance_class: ProvenanceClass::Derived,
                    effect_outcome: if spec.effectful {
                        TaskEffectOutcome::Prepared
                    } else {
                        TaskEffectOutcome::None
                    },
                    owned_obligations: spec.initial_obligations.clone(),
                    last_checkpoint: None,
                    result_or_failure_root: None,
                    reconciliation_root: None,
                    reconciled_disposition: None,
                    resume_fence: self.global_resume_fence,
                    protected_world_digests: protected,
                    budget_limit: spec.budget_limit,
                    budget_spent: BudgetVector::ZERO,
                    pressure: ResourcePressure::Nominal,
                    created_at: *created_at,
                    updated_at: *created_at,
                    recovered_after_restart: false,
                    detail_note: detail_note.clone(),
                    last_journal_sequence: sequence,
                };
                self.idempotency_index
                    .insert(record.idempotency_key.clone(), record.task_id.clone());
                self.tasks.insert(record.task_id.clone(), record);
            }
            TaskJournalEvent::Accepted {
                task_id,
                expected_fence,
                at,
                detail_note,
            } => {
                let t = self.replay_task_mut(task_id, *expected_fence, *at)?;
                if t.state != DurableTaskState::Staged {
                    return Err(DurableTaskError::CorruptJournal(
                        "illegal Accepted replay transition",
                    ));
                }
                t.state = DurableTaskState::Accepted;
                t.updated_at = *at;
                t.detail_note = detail_note.clone();
                t.last_journal_sequence = sequence;
            }
            TaskJournalEvent::Started {
                task_id,
                expected_fence,
                at,
                detail_note,
            } => {
                let t = self.replay_task_mut(task_id, *expected_fence, *at)?;
                if !matches!(
                    t.state,
                    DurableTaskState::Accepted
                        | DurableTaskState::Waiting
                        | DurableTaskState::Blocked
                ) {
                    return Err(DurableTaskError::CorruptJournal(
                        "illegal Started replay transition",
                    ));
                }
                t.state = DurableTaskState::Running;
                if t.effectful && t.effect_outcome == TaskEffectOutcome::Prepared {
                    t.effect_outcome = TaskEffectOutcome::Dispatched;
                }
                t.updated_at = *at;
                t.detail_note = detail_note.clone();
                t.last_journal_sequence = sequence;
            }
            TaskJournalEvent::Checkpointed {
                task_id,
                expected_fence,
                checkpoint,
                budget_delta,
            } => {
                let t = self.replay_task_mut(task_id, *expected_fence, checkpoint.committed_at)?;
                if t.state != DurableTaskState::Running {
                    return Err(DurableTaskError::CorruptJournal(
                        "illegal Checkpointed replay transition",
                    ));
                }
                if let Some(prev) = &t.last_checkpoint
                    && (checkpoint.checkpoint_sequence <= prev.checkpoint_sequence
                        || checkpoint.completed_units < prev.completed_units)
                {
                    return Err(DurableTaskError::CorruptJournal(
                        "non-monotonic checkpoint sequence or completed_units in replay",
                    ));
                }
                let (next_spent, next_pressure) =
                    spend_task_budget(&t.budget_limit, &t.budget_spent, budget_delta).map_err(
                        |_| DurableTaskError::CorruptJournal("overdraft in replayed checkpoint"),
                    )?;
                t.budget_spent = next_spent;
                t.pressure = next_pressure;
                t.last_checkpoint = Some(checkpoint.clone());
                t.updated_at = checkpoint.committed_at;
                t.last_journal_sequence = sequence;
            }
            TaskJournalEvent::Waiting {
                task_id,
                expected_fence,
                at,
                reason,
            } => {
                let t = self.replay_task_mut(task_id, *expected_fence, *at)?;
                if t.state != DurableTaskState::Running {
                    return Err(DurableTaskError::CorruptJournal(
                        "illegal Waiting replay transition",
                    ));
                }
                t.state = DurableTaskState::Waiting;
                t.updated_at = *at;
                t.detail_note = reason.clone();
                t.last_journal_sequence = sequence;
            }
            TaskJournalEvent::Blocked {
                task_id,
                expected_fence,
                at,
                reason,
            } => {
                let t = self.replay_task_mut(task_id, *expected_fence, *at)?;
                if !matches!(
                    t.state,
                    DurableTaskState::Running | DurableTaskState::Waiting
                ) {
                    return Err(DurableTaskError::CorruptJournal(
                        "illegal Blocked replay transition",
                    ));
                }
                t.state = DurableTaskState::Blocked;
                t.updated_at = *at;
                t.detail_note = reason.clone();
                t.last_journal_sequence = sequence;
            }
            TaskJournalEvent::ObligationUpdated {
                task_id,
                expected_fence,
                obligation_id,
                new_state,
                proof_digest,
                at,
            } => {
                let t = self.replay_task_mut(task_id, *expected_fence, *at)?;
                if t.state.is_terminal() {
                    return Err(DurableTaskError::CorruptJournal(
                        "obligation mutation on terminal task",
                    ));
                }
                if *new_state == ObligationState::Verified && proof_digest.is_none() {
                    return Err(DurableTaskError::CorruptJournal(
                        "verified obligation missing proof_digest in journal",
                    ));
                }
                let ob = t
                    .owned_obligations
                    .iter_mut()
                    .find(|o| &o.obligation_id == obligation_id)
                    .ok_or(DurableTaskError::CorruptJournal(
                        "unknown obligation in journal",
                    ))?;
                if matches!(
                    ob.state,
                    ObligationState::Verified
                        | ObligationState::Failed
                        | ObligationState::Cancelled
                ) {
                    return Err(DurableTaskError::CorruptJournal(
                        "terminal obligation mutated in journal",
                    ));
                }
                ob.state = *new_state;
                ob.proof_digest = *proof_digest;
                t.updated_at = *at;
                t.last_journal_sequence = sequence;
            }
            TaskJournalEvent::CancelRequested {
                task_id,
                expected_fence,
                at,
                reason,
            } => {
                let t = self.replay_task_mut(task_id, *expected_fence, *at)?;
                if t.state.is_terminal() || t.state == DurableTaskState::Indeterminate {
                    return Err(DurableTaskError::CorruptJournal(
                        "illegal CancelRequested replay transition",
                    ));
                }
                if t.state == DurableTaskState::Staged {
                    t.state = DurableTaskState::Cancelled;
                    if t.effectful {
                        t.effect_outcome = TaskEffectOutcome::Cancelled;
                    }
                    for ob in &mut t.owned_obligations {
                        if ob.state == ObligationState::Pending {
                            ob.state = ObligationState::Cancelled;
                        }
                    }
                } else {
                    t.state = DurableTaskState::Cancelling;
                }
                t.updated_at = *at;
                t.detail_note = reason.clone();
                t.last_journal_sequence = sequence;
            }
            TaskJournalEvent::CancelDrained {
                task_id,
                expected_fence,
                at,
                cooperative,
                reason,
            } => {
                let t = self.replay_task_mut(task_id, *expected_fence, *at)?;
                if t.state != DurableTaskState::Cancelling {
                    return Err(DurableTaskError::CorruptJournal(
                        "illegal CancelDrained replay transition",
                    ));
                }
                if *cooperative {
                    t.state = DurableTaskState::Cancelled;
                    if t.effectful {
                        t.effect_outcome = TaskEffectOutcome::Cancelled;
                    }
                    for ob in &mut t.owned_obligations {
                        if ob.state == ObligationState::Pending {
                            ob.state = ObligationState::Cancelled;
                        }
                    }
                } else {
                    t.state = DurableTaskState::Indeterminate;
                    t.knowledge_state = KnowledgeState::Unknown;
                    if t.effectful {
                        t.effect_outcome = TaskEffectOutcome::Indeterminate;
                    }
                    for ob in &mut t.owned_obligations {
                        if ob.state == ObligationState::Pending {
                            ob.state = ObligationState::Indeterminate;
                        }
                    }
                }
                t.updated_at = *at;
                t.detail_note = reason.clone();
                t.last_journal_sequence = sequence;
            }
            TaskJournalEvent::Completed {
                task_id,
                expected_fence,
                at,
                result_root,
                knowledge_state,
                detail_note,
            } => {
                let t = self.replay_task_mut(task_id, *expected_fence, *at)?;
                if t.state != DurableTaskState::Running {
                    return Err(DurableTaskError::CorruptJournal(
                        "illegal Completed replay transition",
                    ));
                }
                if t.owned_obligations
                    .iter()
                    .any(|o| o.state != ObligationState::Verified)
                {
                    return Err(DurableTaskError::CorruptJournal(
                        "completed task had unverified obligation in journal",
                    ));
                }
                t.state = DurableTaskState::Completed;
                t.knowledge_state = *knowledge_state;
                if t.effectful {
                    t.effect_outcome = TaskEffectOutcome::Verified;
                }
                t.result_or_failure_root = Some(*result_root);
                t.updated_at = *at;
                t.detail_note = detail_note.clone();
                t.last_journal_sequence = sequence;
            }
            TaskJournalEvent::Failed {
                task_id,
                expected_fence,
                at,
                failure_root,
                panic_quarantined,
                reason,
            } => {
                let t = self.replay_task_mut(task_id, *expected_fence, *at)?;
                if t.state.is_terminal() || t.state == DurableTaskState::Indeterminate {
                    return Err(DurableTaskError::CorruptJournal(
                        "illegal Failed replay transition",
                    ));
                }
                t.state = if *panic_quarantined {
                    DurableTaskState::PanickedQuarantined
                } else {
                    DurableTaskState::Failed
                };
                t.knowledge_state = KnowledgeState::Unknown;
                if t.effectful {
                    t.effect_outcome = if *panic_quarantined {
                        TaskEffectOutcome::Indeterminate
                    } else {
                        TaskEffectOutcome::Failed
                    };
                }
                for ob in &mut t.owned_obligations {
                    if ob.state == ObligationState::Pending {
                        ob.state = if *panic_quarantined {
                            ObligationState::Indeterminate
                        } else {
                            ObligationState::Failed
                        };
                    }
                }
                t.result_or_failure_root = Some(*failure_root);
                t.updated_at = *at;
                t.detail_note = reason.clone();
                t.last_journal_sequence = sequence;
            }
            TaskJournalEvent::MarkedIndeterminate {
                task_id,
                expected_fence,
                at,
                reason,
            } => {
                let t = self.replay_task_mut(task_id, *expected_fence, *at)?;
                if t.state.is_terminal() {
                    return Err(DurableTaskError::CorruptJournal(
                        "illegal MarkedIndeterminate replay transition",
                    ));
                }
                t.state = DurableTaskState::Indeterminate;
                t.knowledge_state = KnowledgeState::Unknown;
                if t.effectful {
                    t.effect_outcome = TaskEffectOutcome::Indeterminate;
                }
                for ob in &mut t.owned_obligations {
                    if ob.state == ObligationState::Pending {
                        ob.state = ObligationState::Indeterminate;
                    }
                }
                t.updated_at = *at;
                t.detail_note = reason.clone();
                t.last_journal_sequence = sequence;
            }
            TaskJournalEvent::Reconciled {
                task_id,
                expected_fence,
                at,
                disposition,
                reconciliation_root,
                reason,
            } => {
                let t = self.replay_task_mut(task_id, *expected_fence, *at)?;
                if t.state != DurableTaskState::Indeterminate {
                    return Err(DurableTaskError::CorruptJournal(
                        "illegal Reconciled replay transition",
                    ));
                }
                t.state = DurableTaskState::ReconciledTerminal;
                t.reconciliation_root = Some(*reconciliation_root);
                t.reconciled_disposition = Some(*disposition);
                t.knowledge_state = KnowledgeState::Known;
                if t.effectful {
                    t.effect_outcome = match disposition {
                        ReconciledDisposition::ConfirmedCompleted => TaskEffectOutcome::Verified,
                        ReconciledDisposition::ConfirmedNotApplied => TaskEffectOutcome::Cancelled,
                        ReconciledDisposition::Compensated => TaskEffectOutcome::Verified,
                    };
                }
                for ob in &mut t.owned_obligations {
                    if matches!(
                        ob.state,
                        ObligationState::Pending | ObligationState::Indeterminate
                    ) {
                        ob.state = match disposition {
                            ReconciledDisposition::ConfirmedCompleted
                            | ReconciledDisposition::Compensated => ObligationState::Verified,
                            ReconciledDisposition::ConfirmedNotApplied => {
                                ObligationState::Cancelled
                            }
                        };
                        ob.proof_digest = Some(*reconciliation_root);
                    }
                }
                t.updated_at = *at;
                t.detail_note = reason.clone();
                t.last_journal_sequence = sequence;
            }
            TaskJournalEvent::RestartRecovered {
                reopen_at,
                new_global_fence,
            } => {
                if *new_global_fence <= self.global_resume_fence {
                    return Err(DurableTaskError::CorruptJournal(
                        "non-monotonic resume fence in RestartRecovered",
                    ));
                }
                self.global_resume_fence = *new_global_fence;
                for task in self.tasks.values_mut() {
                    if task.state.is_terminal() {
                        continue;
                    }
                    task.resume_fence = *new_global_fence;
                    task.recovered_after_restart = true;
                    if *reopen_at > task.updated_at {
                        task.updated_at = *reopen_at;
                    }
                    task.last_journal_sequence = sequence;
                    match task.state {
                        DurableTaskState::Running | DurableTaskState::Cancelling => {
                            let has_pending_ob = task
                                .owned_obligations
                                .iter()
                                .any(|o| o.state == ObligationState::Pending);
                            if task.effectful || has_pending_ob {
                                // Fail-closed: interrupted effectful/obligation-bearing execution
                                // MUST become Indeterminate, never silently cancelled or completed.
                                task.state = DurableTaskState::Indeterminate;
                                task.knowledge_state = KnowledgeState::Unknown;
                                if task.effectful {
                                    task.effect_outcome = TaskEffectOutcome::Indeterminate;
                                }
                                for ob in &mut task.owned_obligations {
                                    if ob.state == ObligationState::Pending {
                                        ob.state = ObligationState::Indeterminate;
                                    }
                                }
                                task.detail_note =
                                    "process died during active effectful execution; reconcile before retry"
                                        .to_owned();
                            } else {
                                // Pure read-only task without unverified effects pauses safely at
                                // its last durable checkpoint for explicit fenced resume.
                                task.state = DurableTaskState::Blocked;
                                task.detail_note =
                                    "process restarted; resume from last_checkpoint under new resume_fence"
                                        .to_owned();
                            }
                        }
                        DurableTaskState::Staged
                        | DurableTaskState::Accepted
                        | DurableTaskState::Waiting
                        | DurableTaskState::Blocked
                        | DurableTaskState::Indeterminate => {}
                        DurableTaskState::Completed
                        | DurableTaskState::Cancelled
                        | DurableTaskState::Failed
                        | DurableTaskState::PanickedQuarantined
                        | DurableTaskState::ReconciledTerminal => {}
                    }
                }
            }
        }
        Ok(())
    }

    fn replay_task_mut(
        &mut self,
        task_id: &TaskId,
        expected_fence: u64,
        at: TimestampNs,
    ) -> Result<&mut DurableTaskRecord, DurableTaskError> {
        let task = self
            .tasks
            .get_mut(task_id)
            .ok_or(DurableTaskError::CorruptJournal(
                "event references unknown task",
            ))?;
        if task.resume_fence != expected_fence {
            return Err(DurableTaskError::CorruptJournal(
                "resume fence mismatch during journal replay",
            ));
        }
        if at < task.updated_at {
            return Err(DurableTaskError::CorruptJournal(
                "clock regression during journal replay",
            ));
        }
        Ok(task)
    }
}

/// Explicit viewer/caller authority supplied to the MCP task presentation adapter.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct McpViewerAuthority {
    /// Authenticated caller principal.
    pub principal: String,
    /// Narrowed capabilities held by the caller.
    pub capabilities: BTreeSet<String>,
    /// Viewer's privacy projection scope.
    pub privacy_scope: String,
    /// Expected `ContractBasis` digest.
    pub expected_contract_basis: ContentDigest,
    /// Minimum required policy epoch (stale task policy epochs fail closed).
    pub minimum_policy_epoch: u64,
    /// Caller-requested byte ceiling (clamped to `<= MAX_MCP_TOOL_OUTPUT_BYTES`).
    pub max_output_bytes: usize,
}

impl McpViewerAuthority {
    fn validate(&self) -> Result<(), DurableTaskError> {
        validate_short_text(&self.principal, "principal")?;
        validate_short_text(&self.privacy_scope, "privacy_scope")?;
        if !valid_sha256_nonzero(self.expected_contract_basis) {
            return Err(DurableTaskError::InvalidInput {
                field: "expected_contract_basis",
            });
        }
        if self.minimum_policy_epoch == 0 || self.max_output_bytes == 0 {
            return Err(DurableTaskError::InvalidInput {
                field: "max_output_bytes",
            });
        }
        Ok(())
    }
}

/// Ephemeral advisory MCP progress notification.
///
/// Explicitly distinct from durable task state (`AGENT_COGNITION_AND_CONTROL.md:1439`):
/// `is_durable_state` is always `false`, and emitting progress NEVER mutates the durable journal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct McpProgressNotification {
    /// Target durable task ID.
    pub task_id: TaskId,
    /// Opaque progress token bound to one observation request.
    pub progress_token: String,
    /// Advisory units reported completed.
    pub advisory_completed_units: u64,
    /// Optional advisory total units.
    pub advisory_total_units: Option<u64>,
    /// Last durable checkpoint sequence actually committed in the ledger (`0` if none).
    pub durable_checkpoint_sequence: u64,
    /// Always `false`: progress notifications are telemetry, never durable task truth.
    pub is_durable_state: bool,
    /// Always `false`: telemetry never grants effect authority.
    pub grants_effect_authority: bool,
}

/// Bounded, read-only `AVIEW-005` (`operation`) MCP projection over one durable task.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct McpDurableTaskProjection {
    /// Registered schema identity (`MCP_TASK_PROJECTION_SCHEMA`).
    pub schema: &'static str,
    /// Registered view (`AgentView::Operation`, `AVIEW-005`).
    pub view: AgentView,
    /// Stable task identifier.
    pub task_id: TaskId,
    /// Registered `fss/1` operation (`AOP-*`).
    pub operation: AgentOperation,
    /// Operation instance identifier.
    pub operation_id: OperationId,
    /// Principal scope digest (never raw credentials).
    pub principal_and_capability_digest: ContentDigest,
    /// Negotiated `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Grounding MVCC ledger anchor.
    pub basis_anchor: LedgerAnchor,
    /// Immutable input specification root.
    pub input_root: ContentDigest,
    /// Pinned non-latest policy epochs.
    pub policy_epochs: TaskPolicyEpochs,
    /// Non-collapsed durable task state.
    pub state: DurableTaskState,
    /// Registered `fss/1` response task state.
    pub response_task_state: ResponseTaskState,
    /// Registered `fss/1` response outcome.
    pub response_outcome: ResponseOutcome,
    /// Registered safe-retry guidance.
    pub safe_retry: ResponseSafeRetry,
    /// Orthogonal knowledge state.
    pub knowledge_state: KnowledgeState,
    /// Orthogonal provenance class.
    pub provenance_class: ProvenanceClass,
    /// Orthogonal access transform applied for this viewer.
    pub access_transform: TaskAccessTransform,
    /// Orthogonal effect outcome.
    pub effect_outcome: TaskEffectOutcome,
    /// Current monotone resume fence.
    pub resume_fence: u64,
    /// Latest durable checkpoint (stage label redacted if `PrivacyRedacted`).
    pub last_checkpoint: Option<TaskCheckpoint>,
    /// Terminal result or failure/quarantine root, if any.
    pub result_or_failure_root: Option<ContentDigest>,
    /// Reconciliation proof root, if `ReconciledTerminal`.
    pub reconciliation_root: Option<ContentDigest>,
    /// Reconciliation disposition, if `ReconciledTerminal`.
    pub reconciled_disposition: Option<ReconciledDisposition>,
    /// Owned obligations with expected proofs and current states.
    pub owned_obligations: Vec<TaskObligationRecord>,
    /// Protected possible worlds preserved verbatim across redaction and restart.
    pub protected_world_digests: Vec<ContentDigest>,
    /// Current resource pressure from budget ledger utilization.
    pub pressure: ResourcePressure,
    /// Whether this task survived at least one process restart recovery.
    pub recovered_after_restart: bool,
    /// Bounded operator/agent reconciliation guidance.
    pub reconciliation_guidance: &'static str,
    /// Bounded detail note (redacted to `"[redacted:privacy_scope]"` when `PrivacyRedacted`).
    pub detail_note: String,
    /// Evaluation timestamp of this projection.
    pub projected_at: TimestampNs,
    /// Canonical `AVIEW-005` JSON representation.
    pub canonical_json: String,
    /// Exact byte length of `canonical_json`.
    pub projection_bytes: usize,
    /// Mandatory lock: MCP presentation never grants effect authority (`INV-099`).
    pub transport_grants_authority: bool,
    /// Mandatory lock: observation projections are strictly read-only.
    pub projection_is_read_only: bool,
    /// Mandatory lock: progress notifications never replace durable task state.
    pub progress_notification_is_durable_state: bool,
    /// Mandatory lock: task projection never certifies physical absence.
    pub certifies_physical_absence: bool,
    /// Domain-separated SHA-256 projection digest (`SCHEMA-DOMAIN-MCP-DURABLE-TASK-PROJECTION-001`).
    pub projection_digest: ContentDigest,
}

/// Sealed audit receipt over the entire durable MCP task journal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct McpDurableTaskAudit {
    /// Evaluation timestamp of this audit.
    pub audited_at: TimestampNs,
    /// Current verified journal head pin (if non-empty).
    pub journal_head_pin: Option<TaskJournalPin>,
    /// Total committed journal records.
    pub total_journal_records: usize,
    /// Current global resume fence high-water mark.
    pub global_resume_fence: u64,
    /// Total distinct durable tasks tracked.
    pub total_tasks: usize,
    /// Count of tasks by non-collapsed state name.
    pub counts_by_state: BTreeMap<String, u64>,
    /// Total pending obligations across all non-terminal tasks.
    pub pending_obligations: usize,
    /// Total indeterminate obligations requiring explicit reconciliation.
    pub indeterminate_obligations: usize,
    /// Total protected possible-world digests preserved across all tasks.
    pub total_protected_worlds: usize,
    /// Whether the writer is currently poisoned.
    pub writer_poisoned: bool,
    /// Mandatory non-authority lock.
    pub transport_grants_authority: bool,
    /// Domain-separated SHA-256 audit digest (`SCHEMA-DOMAIN-MCP-DURABLE-TASK-AUDIT-001`).
    pub audit_digest: ContentDigest,
}

/// Stateless presentation adapter projecting application-owned durable tasks over MCP.
pub struct McpTaskProjectionAdapter;

impl McpTaskProjectionAdapter {
    fn project_task_record(
        task: &DurableTaskRecord,
        viewer: &McpViewerAuthority,
        projected_at: TimestampNs,
        authorized_by_action: bool,
    ) -> Result<McpDurableTaskProjection, DurableTaskError> {
        viewer.validate()?;

        // Principal & capability boundary: deny cross-principal access unless explicitly granted.
        let is_owner = viewer.principal == task.principal;
        let can_observe_all = viewer.capabilities.contains(CAP_TASK_OBSERVE_ALL);
        if !is_owner && !can_observe_all && !authorized_by_action {
            return Err(DurableTaskError::AccessDenied(
                "principal is not authorized to observe this durable task",
            ));
        }

        // Contract basis & policy epoch freshness checks.
        if viewer.expected_contract_basis != task.contract_basis_digest {
            return Err(DurableTaskError::StaleContractBasis);
        }
        if task.policy_epochs.policy_epoch < viewer.minimum_policy_epoch {
            return Err(DurableTaskError::StalePolicyEpoch);
        }

        // Determine orthogonal access transform (redacting sensitive notes on narrowed privacy scope
        // while strictly preserving protected_world_digests, obligations, and indeterminate warnings).
        let (access_transform, detail_note, last_checkpoint) =
            if viewer.privacy_scope != task.privacy_scope {
                let redacted_cp = task.last_checkpoint.as_ref().map(|cp| TaskCheckpoint {
                    stage_label: "[redacted:privacy_scope]".to_owned(),
                    ..cp.clone()
                });
                (
                    TaskAccessTransform::PrivacyRedacted,
                    "[redacted:privacy_scope]".to_owned(),
                    redacted_cp,
                )
            } else if !is_owner && !viewer.capabilities.contains(CAP_TASK_CANCEL) {
                (
                    TaskAccessTransform::CapabilityRestricted,
                    task.detail_note.clone(),
                    task.last_checkpoint.clone(),
                )
            } else {
                (
                    TaskAccessTransform::UnredactedScoped,
                    task.detail_note.clone(),
                    task.last_checkpoint.clone(),
                )
            };

        let mut projection = McpDurableTaskProjection {
            schema: MCP_TASK_PROJECTION_SCHEMA,
            view: AgentView::Operation,
            task_id: task.task_id.clone(),
            operation: task.operation,
            operation_id: task.operation_id.clone(),
            principal_and_capability_digest: task.principal_and_capability_digest,
            contract_basis_digest: task.contract_basis_digest,
            basis_anchor: task.basis_anchor.clone(),
            input_root: task.input_root,
            policy_epochs: task.policy_epochs,
            state: task.state,
            response_task_state: task.state.to_response_task_state(),
            response_outcome: task.state.to_response_outcome(),
            safe_retry: task.safe_retry(),
            knowledge_state: task.knowledge_state,
            provenance_class: task.provenance_class,
            access_transform,
            effect_outcome: task.effect_outcome,
            resume_fence: task.resume_fence,
            last_checkpoint,
            result_or_failure_root: task.result_or_failure_root,
            reconciliation_root: task.reconciliation_root,
            reconciled_disposition: task.reconciled_disposition,
            owned_obligations: task.owned_obligations.clone(),
            protected_world_digests: task.protected_world_digests.clone(),
            pressure: task.pressure,
            recovered_after_restart: task.recovered_after_restart,
            reconciliation_guidance: task.reconciliation_guidance(),
            detail_note,
            projected_at,
            canonical_json: String::new(),
            projection_bytes: 0,
            transport_grants_authority: false,
            projection_is_read_only: true,
            progress_notification_is_durable_state: false,
            certifies_physical_absence: false,
            projection_digest: ContentDigest::sha256(b""),
        };

        let json = render_projection_json(&projection);
        let effective_limit = viewer.max_output_bytes.min(MAX_MCP_TOOL_OUTPUT_BYTES);
        if json.len() > effective_limit {
            return Err(DurableTaskError::OutputBudgetExceeded {
                actual_bytes: json.len(),
                max_bytes: effective_limit,
            });
        }
        projection.projection_bytes = json.len();
        projection.canonical_json = json;
        projection.projection_digest = compute_projection_digest(&projection);
        Ok(projection)
    }

    /// Projects one durable task into a bounded, capability- and privacy-scoped `AVIEW-005`
    /// (`operation`) MCP projection without mutating durable state.
    pub fn project_task<S: TaskJournalStore>(
        ledger: &DurableTaskLedger<S>,
        task_id: &TaskId,
        viewer: &McpViewerAuthority,
        projected_at: TimestampNs,
    ) -> Result<McpDurableTaskProjection, DurableTaskError> {
        viewer.validate()?;
        let task = ledger.get_task(task_id).ok_or(DurableTaskError::NotFound)?;
        Self::project_task_record(task, viewer, projected_at, false)
    }

    /// Lists up to `max_entries` (`<= MAX_TASK_LIST_PAGE_ENTRIES`) authorized task projections in
    /// deterministic `TaskId` order, returning `(projections, next_after_task_id)`.
    pub fn list_tasks<S: TaskJournalStore>(
        ledger: &DurableTaskLedger<S>,
        viewer: &McpViewerAuthority,
        after_task_id: Option<&str>,
        max_entries: usize,
        projected_at: TimestampNs,
    ) -> Result<(Vec<McpDurableTaskProjection>, Option<String>), DurableTaskError> {
        viewer.validate()?;
        if max_entries == 0 || max_entries > MAX_TASK_LIST_PAGE_ENTRIES {
            return Err(DurableTaskError::InvalidInput {
                field: "max_entries",
            });
        }
        let can_observe_all = viewer.capabilities.contains(CAP_TASK_OBSERVE_ALL);
        let mut results = Vec::new();
        let mut total_bytes = 0usize;
        let effective_limit = viewer.max_output_bytes.min(MAX_MCP_TOOL_OUTPUT_BYTES);
        let mut has_more = false;

        for task in ledger.tasks() {
            if let Some(cursor) = after_task_id
                && task.task_id.as_str() <= cursor
            {
                continue;
            }
            if task.principal != viewer.principal && !can_observe_all {
                continue;
            }
            if task.contract_basis_digest != viewer.expected_contract_basis
                || task.policy_epochs.policy_epoch < viewer.minimum_policy_epoch
            {
                continue;
            }
            if results.len() == max_entries {
                has_more = true;
                break;
            }
            let proj = Self::project_task(ledger, &task.task_id, viewer, projected_at)?;
            let next_total = total_bytes.saturating_add(proj.projection_bytes);
            if next_total > effective_limit {
                if results.is_empty() {
                    return Err(DurableTaskError::OutputBudgetExceeded {
                        actual_bytes: next_total,
                        max_bytes: effective_limit,
                    });
                }
                has_more = true;
                break;
            }
            total_bytes = next_total;
            results.push(proj);
        }

        let continuation = if has_more {
            results.last().map(|p| p.task_id.as_str().to_owned())
        } else {
            None
        };
        Ok((results, continuation))
    }

    /// Presents a cooperative cancellation request over MCP.
    /// Requires owner principal or explicit `task:cancel` capability, matching contract basis,
    /// and matching `resume_fence`. Pre-validates output byte ceiling atomically BEFORE committing
    /// to the durable journal so an oversized response never leaves an unreported mutation.
    pub fn request_cancel_via_mcp<S: TaskJournalStore>(
        ledger: &mut DurableTaskLedger<S>,
        task_id: &TaskId,
        viewer: &McpViewerAuthority,
        expected_fence: u64,
        at: TimestampNs,
        reason: impl Into<String>,
    ) -> Result<McpDurableTaskProjection, DurableTaskError> {
        viewer.validate()?;
        let reason = reason.into();
        validate_detail_text(&reason, "reason")?;
        ledger.require_unpoisoned()?;
        let mut simulated = {
            let task = ledger.require_task_with_fence(
                task_id,
                expected_fence,
                viewer.expected_contract_basis,
                at,
            )?;
            let is_owner = viewer.principal == task.principal;
            let has_cancel = viewer.capabilities.contains(CAP_TASK_CANCEL);
            if !is_owner && !has_cancel {
                return Err(DurableTaskError::AccessDenied(
                    "principal lacks task:cancel authority for this task",
                ));
            }
            if task.policy_epochs.policy_epoch < viewer.minimum_policy_epoch {
                return Err(DurableTaskError::StalePolicyEpoch);
            }
            if task.state.is_terminal() || task.state == DurableTaskState::Indeterminate {
                return Err(DurableTaskError::InvalidTransition {
                    from: task.state,
                    action: "request_cancel",
                });
            }
            task.clone()
        };
        if simulated.state == DurableTaskState::Staged {
            simulated.state = DurableTaskState::Cancelled;
            if simulated.effectful {
                simulated.effect_outcome = TaskEffectOutcome::Cancelled;
            }
            for ob in &mut simulated.owned_obligations {
                if ob.state == ObligationState::Pending {
                    ob.state = ObligationState::Cancelled;
                }
            }
            simulated.updated_at = at;
            simulated.detail_note = reason.clone();
        } else if simulated.state != DurableTaskState::Cancelling {
            simulated.state = DurableTaskState::Cancelling;
            simulated.updated_at = at;
            simulated.detail_note = reason.clone();
        }
        // Pre-validate projection size and viewer contract BEFORE committing to the journal.
        let _ = Self::project_task_record(&simulated, viewer, at, true)?;
        ledger.request_cancel(
            task_id,
            expected_fence,
            viewer.expected_contract_basis,
            at,
            reason,
        )?;
        let updated = ledger.get_task(task_id).ok_or(DurableTaskError::NotFound)?;
        Self::project_task_record(updated, viewer, at, true)
    }

    /// Presents an explicit reconciliation of an `Indeterminate` task over MCP.
    /// Requires owner principal or `task:reconcile`, matching contract basis, current `resume_fence`,
    /// and a verified nonzero `reconciliation_root`. Pre-validates output byte ceiling atomically
    /// BEFORE committing to the durable journal.
    #[allow(clippy::too_many_arguments)]
    pub fn reconcile_via_mcp<S: TaskJournalStore>(
        ledger: &mut DurableTaskLedger<S>,
        task_id: &TaskId,
        viewer: &McpViewerAuthority,
        expected_fence: u64,
        at: TimestampNs,
        disposition: ReconciledDisposition,
        reconciliation_root: ContentDigest,
        reason: impl Into<String>,
    ) -> Result<McpDurableTaskProjection, DurableTaskError> {
        viewer.validate()?;
        let reason = reason.into();
        validate_detail_text(&reason, "reason")?;
        if !valid_sha256_nonzero(reconciliation_root) {
            return Err(DurableTaskError::InvalidInput {
                field: "reconciliation_root",
            });
        }
        ledger.require_unpoisoned()?;
        let mut simulated = {
            let task = ledger.require_task_with_fence(
                task_id,
                expected_fence,
                viewer.expected_contract_basis,
                at,
            )?;
            let is_owner = viewer.principal == task.principal;
            let has_reconcile = viewer.capabilities.contains(CAP_TASK_RECONCILE);
            if !is_owner && !has_reconcile {
                return Err(DurableTaskError::AccessDenied(
                    "principal lacks task:reconcile authority for this task",
                ));
            }
            if task.policy_epochs.policy_epoch < viewer.minimum_policy_epoch {
                return Err(DurableTaskError::StalePolicyEpoch);
            }
            if task.state != DurableTaskState::Indeterminate {
                return Err(DurableTaskError::InvalidTransition {
                    from: task.state,
                    action: "reconcile_indeterminate",
                });
            }
            task.clone()
        };
        simulated.state = DurableTaskState::ReconciledTerminal;
        simulated.reconciliation_root = Some(reconciliation_root);
        simulated.reconciled_disposition = Some(disposition);
        simulated.knowledge_state = KnowledgeState::Known;
        if simulated.effectful {
            simulated.effect_outcome = match disposition {
                ReconciledDisposition::ConfirmedCompleted | ReconciledDisposition::Compensated => {
                    TaskEffectOutcome::Verified
                }
                ReconciledDisposition::ConfirmedNotApplied => TaskEffectOutcome::Cancelled,
            };
        }
        for ob in &mut simulated.owned_obligations {
            if matches!(
                ob.state,
                ObligationState::Pending | ObligationState::Indeterminate
            ) {
                ob.state = match disposition {
                    ReconciledDisposition::ConfirmedCompleted
                    | ReconciledDisposition::Compensated => ObligationState::Verified,
                    ReconciledDisposition::ConfirmedNotApplied => ObligationState::Cancelled,
                };
                ob.proof_digest = Some(reconciliation_root);
            }
        }
        simulated.updated_at = at;
        simulated.detail_note = reason.clone();
        // Pre-validate projection size and viewer contract BEFORE committing to the journal.
        let _ = Self::project_task_record(&simulated, viewer, at, true)?;
        ledger.reconcile_indeterminate(
            task_id,
            expected_fence,
            viewer.expected_contract_basis,
            at,
            disposition,
            reconciliation_root,
            reason,
        )?;
        let updated = ledger.get_task(task_id).ok_or(DurableTaskError::NotFound)?;
        Self::project_task_record(updated, viewer, at, true)
    }

    /// Emits an ephemeral advisory MCP progress notification without mutating durable task state.
    pub fn emit_advisory_progress<S: TaskJournalStore>(
        ledger: &DurableTaskLedger<S>,
        task_id: &TaskId,
        viewer: &McpViewerAuthority,
        progress_token: impl Into<String>,
        advisory_completed_units: u64,
        advisory_total_units: Option<u64>,
    ) -> Result<McpProgressNotification, DurableTaskError> {
        viewer.validate()?;
        let progress_token = progress_token.into();
        validate_short_text(&progress_token, "progress_token")?;
        let task = ledger.get_task(task_id).ok_or(DurableTaskError::NotFound)?;
        let is_owner = viewer.principal == task.principal;
        if !is_owner && !viewer.capabilities.contains(CAP_TASK_OBSERVE_ALL) {
            return Err(DurableTaskError::AccessDenied(
                "principal not authorized for task progress",
            ));
        }
        if viewer.expected_contract_basis != task.contract_basis_digest {
            return Err(DurableTaskError::StaleContractBasis);
        }
        Ok(McpProgressNotification {
            task_id: task.task_id.clone(),
            progress_token,
            advisory_completed_units,
            advisory_total_units,
            durable_checkpoint_sequence: task
                .last_checkpoint
                .as_ref()
                .map_or(0, |cp| cp.checkpoint_sequence),
            is_durable_state: false,
            grants_effect_authority: false,
        })
    }

    /// Produces a sealed audit receipt over the entire durable task ledger.
    #[must_use]
    pub fn audit<S: TaskJournalStore>(
        ledger: &DurableTaskLedger<S>,
        audited_at: TimestampNs,
    ) -> McpDurableTaskAudit {
        let mut counts_by_state: BTreeMap<String, u64> = BTreeMap::new();
        let mut pending_obligations = 0usize;
        let mut indeterminate_obligations = 0usize;
        let mut total_protected_worlds = 0usize;

        for task in ledger.tasks() {
            *counts_by_state
                .entry(task.state.as_str().to_owned())
                .or_insert(0) += 1;
            total_protected_worlds += task.protected_world_digests.len();
            for ob in &task.owned_obligations {
                match ob.state {
                    ObligationState::Pending => pending_obligations += 1,
                    ObligationState::Indeterminate => indeterminate_obligations += 1,
                    ObligationState::Verified
                    | ObligationState::Failed
                    | ObligationState::Cancelled => {}
                }
            }
        }

        let mut audit = McpDurableTaskAudit {
            audited_at,
            journal_head_pin: ledger.head_pin(),
            total_journal_records: ledger.store().records().len(),
            global_resume_fence: ledger.current_resume_fence(),
            total_tasks: ledger.tasks.len(),
            counts_by_state,
            pending_obligations,
            indeterminate_obligations,
            total_protected_worlds,
            writer_poisoned: ledger.is_poisoned(),
            transport_grants_authority: false,
            audit_digest: ContentDigest::sha256(b""),
        };
        audit.audit_digest = compute_audit_digest(&audit);
        audit
    }
}

/// Independently verifies an [`McpDurableTaskProjection`] for digest integrity, non-authority
/// invariants, and zero secret-marker leakage.
pub fn verify_task_projection(
    projection: &McpDurableTaskProjection,
) -> Result<(), DurableTaskError> {
    if projection.schema != MCP_TASK_PROJECTION_SCHEMA
        || projection.view != AgentView::Operation
        || projection.transport_grants_authority
        || !projection.projection_is_read_only
        || projection.progress_notification_is_durable_state
        || projection.certifies_physical_absence
    {
        return Err(DurableTaskError::Tampered(
            "mandatory non-authority or view invariant violated",
        ));
    }
    if projection.response_task_state != projection.state.to_response_task_state()
        || projection.response_outcome != projection.state.to_response_outcome()
    {
        return Err(DurableTaskError::Tampered(
            "response state/outcome disagrees with durable task state",
        ));
    }
    if projection.projection_bytes != projection.canonical_json.len()
        || projection.projection_bytes > MAX_MCP_TOOL_OUTPUT_BYTES
    {
        return Err(DurableTaskError::Tampered(
            "projection byte length mismatch or ceiling violation",
        ));
    }
    if contains_secret_marker(&projection.canonical_json)
        || contains_secret_marker(&projection.detail_note)
    {
        return Err(DurableTaskError::Tampered(
            "secret-like material detected in projection",
        ));
    }
    let expected_json = render_projection_json(projection);
    if expected_json != projection.canonical_json {
        return Err(DurableTaskError::Tampered(
            "canonical JSON disagrees with projection fields",
        ));
    }
    if compute_projection_digest(projection) != projection.projection_digest {
        return Err(DurableTaskError::Tampered("projection digest mismatch"));
    }
    Ok(())
}

/// Independently verifies an [`McpDurableTaskAudit`] for digest integrity and non-authority locks.
pub fn verify_task_audit(audit: &McpDurableTaskAudit) -> Result<(), DurableTaskError> {
    if audit.transport_grants_authority {
        return Err(DurableTaskError::Tampered(
            "audit transport_grants_authority must be false",
        ));
    }
    let state_sum: u64 = audit.counts_by_state.values().copied().sum();
    if state_sum != audit.total_tasks as u64 {
        return Err(DurableTaskError::Tampered(
            "counts_by_state sum disagrees with total_tasks",
        ));
    }
    if compute_audit_digest(audit) != audit.audit_digest {
        return Err(DurableTaskError::Tampered("audit digest mismatch"));
    }
    Ok(())
}

fn render_projection_json(p: &McpDurableTaskProjection) -> String {
    let checkpoint_json = match &p.last_checkpoint {
        Some(cp) => {
            let total = cp
                .total_units
                .map_or_else(|| "null".to_owned(), |v| v.to_string());
            format!(
                "{{\"checkpoint_sequence\":{},\"checkpoint_digest\":\"{}\",\"committed_at_ns\":{},\"completed_units\":{},\"total_units\":{},\"stage_label\":\"{}\",\"is_durable_checkpoint\":true}}",
                cp.checkpoint_sequence,
                cp.checkpoint_digest.to_text(),
                cp.committed_at.0,
                cp.completed_units,
                total,
                escape_json(&cp.stage_label),
            )
        }
        None => "null".to_owned(),
    };
    let obligations_json: Vec<String> = p
        .owned_obligations
        .iter()
        .map(|ob| {
            let proof = ob
                .proof_digest
                .map_or_else(|| "null".to_owned(), |d| format!("\"{}\"", d.to_text()));
            format!(
                "{{\"obligation_id\":\"{}\",\"state\":\"{}\",\"expected_proof\":\"{}\",\"proof_digest\":{}}}",
                escape_json(ob.obligation_id.as_str()),
                obligation_state_str(ob.state),
                escape_json(&ob.expected_proof),
                proof
            )
        })
        .collect();
    let worlds_json: Vec<String> = p
        .protected_world_digests
        .iter()
        .map(|d| format!("\"{}\"", d.to_text()))
        .collect();
    let result_root = p
        .result_or_failure_root
        .map_or_else(|| "null".to_owned(), |d| format!("\"{}\"", d.to_text()));
    let recon_root = p
        .reconciliation_root
        .map_or_else(|| "null".to_owned(), |d| format!("\"{}\"", d.to_text()));
    let recon_disp = p
        .reconciled_disposition
        .map_or_else(|| "null".to_owned(), |d| format!("\"{}\"", d.as_str()));

    format!(
        concat!(
            "{{\"schema\":\"{}\",\"view\":\"{}\",\"view_id\":\"{}\",",
            "\"task_id\":\"{}\",\"operation\":\"{}\",\"operation_id\":\"{}\",",
            "\"principal_and_capability_digest\":\"{}\",\"contract_basis_digest\":\"{}\",",
            "\"basis_anchor\":{{\"site_lineage\":\"{}\",\"ledger_epoch\":{},\"commit_sequence\":{},\"state_root\":\"{}\"}},",
            "\"input_root\":\"{}\",",
            "\"policy_epochs\":{{\"schema\":{},\"adapter\":{},\"model\":{},\"calibration\":{},\"policy\":{}}},",
            "\"state\":\"{}\",\"response_task_state\":\"{}\",\"response_outcome\":\"{}\",\"safe_retry\":\"{}\",",
            "\"knowledge_state\":\"{}\",\"provenance_class\":\"{}\",\"access_transform\":\"{}\",\"effect_outcome\":\"{}\",",
            "\"resume_fence\":{},\"recovered_after_restart\":{},\"pressure\":\"{}\",",
            "\"progress\":{{\"last_checkpoint\":{},\"progress_notification_is_durable_state\":false}},",
            "\"proofExpected\":[{}],\"obligations\":[{}],",
            "\"protected_world_digests\":[{}],",
            "\"result_or_failure_root\":{},\"reconciliation\":{{\"guidance\":\"{}\",\"reconciliation_root\":{},\"disposition\":{}}},",
            "\"detail_note\":\"{}\",\"projected_at_ns\":{},",
            "\"transport_grants_authority\":false,\"projection_is_read_only\":true,\"certifies_physical_absence\":false}}"
        ),
        p.schema,
        p.view.name(),
        p.view.id(),
        escape_json(p.task_id.as_str()),
        p.operation.id(),
        escape_json(p.operation_id.as_str()),
        p.principal_and_capability_digest.to_text(),
        p.contract_basis_digest.to_text(),
        escape_json(&p.basis_anchor.site_lineage),
        p.basis_anchor.ledger_epoch,
        p.basis_anchor.commit_sequence,
        p.basis_anchor.state_root.to_text(),
        p.input_root.to_text(),
        p.policy_epochs.schema_epoch,
        p.policy_epochs.adapter_epoch,
        p.policy_epochs.model_epoch,
        p.policy_epochs.calibration_epoch,
        p.policy_epochs.policy_epoch,
        p.state.as_str(),
        p.response_task_state.as_str(),
        p.response_outcome.as_str(),
        p.safe_retry.as_str(),
        p.knowledge_state.as_str(),
        p.provenance_class.as_str(),
        p.access_transform.as_str(),
        p.effect_outcome.as_str(),
        p.resume_fence,
        p.recovered_after_restart,
        p.pressure.as_str(),
        checkpoint_json,
        p.owned_obligations
            .iter()
            .map(|o| format!("\"{}\"", escape_json(&o.expected_proof)))
            .collect::<Vec<_>>()
            .join(","),
        obligations_json.join(","),
        worlds_json.join(","),
        result_root,
        escape_json(p.reconciliation_guidance),
        recon_root,
        recon_disp,
        escape_json(&p.detail_note),
        p.projected_at.0,
    )
}

fn compute_projection_digest(p: &McpDurableTaskProjection) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    e.text(MCP_DURABLE_TASK_PROJECTION_DOMAIN);
    e.text(p.schema);
    e.text(p.view.id());
    encode_task_id(&mut e, &p.task_id);
    e.text(p.operation.id());
    p.operation_id.encode_canonical(&mut e);
    e.digest(p.principal_and_capability_digest);
    e.digest(p.contract_basis_digest);
    p.basis_anchor.encode_canonical(&mut e);
    e.digest(p.input_root);
    p.policy_epochs.encode(&mut e);
    e.tag(p.state.tag());
    e.text(p.response_task_state.as_str());
    e.text(p.response_outcome.as_str());
    e.text(p.safe_retry.as_str());
    e.text(p.knowledge_state.as_str());
    e.text(p.provenance_class.as_str());
    e.text(p.access_transform.as_str());
    e.tag(p.effect_outcome.tag());
    e.u64(p.resume_fence);
    match &p.last_checkpoint {
        Some(cp) => {
            e.bool(true);
            cp.encode(&mut e);
        }
        None => e.bool(false),
    }
    encode_opt_digest(&mut e, p.result_or_failure_root);
    encode_opt_digest(&mut e, p.reconciliation_root);
    match p.reconciled_disposition {
        Some(d) => {
            e.bool(true);
            e.tag(d.tag());
        }
        None => e.bool(false),
    }
    e.u64(p.owned_obligations.len() as u64);
    for ob in &p.owned_obligations {
        ob.encode(&mut e);
    }
    e.u64(p.protected_world_digests.len() as u64);
    for w in &p.protected_world_digests {
        e.digest(*w);
    }
    e.text(p.pressure.as_str());
    e.bool(p.recovered_after_restart);
    e.text(p.reconciliation_guidance);
    e.text(&p.detail_note);
    e.i128(p.projected_at.0);
    e.u64(p.projection_bytes as u64);
    e.digest(ContentDigest::sha256(p.canonical_json.as_bytes()));
    e.bool(p.transport_grants_authority);
    e.bool(p.projection_is_read_only);
    e.bool(p.progress_notification_is_durable_state);
    e.bool(p.certifies_physical_absence);
    ContentDigest::sha256(&e.finish())
}

fn compute_audit_digest(a: &McpDurableTaskAudit) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    e.text(MCP_DURABLE_TASK_AUDIT_DOMAIN);
    e.i128(a.audited_at.0);
    match a.journal_head_pin {
        Some(pin) => {
            e.bool(true);
            e.u64(pin.sequence);
            e.digest(pin.record_digest);
        }
        None => e.bool(false),
    }
    e.u64(a.total_journal_records as u64);
    e.u64(a.global_resume_fence);
    e.u64(a.total_tasks as u64);
    e.u64(a.counts_by_state.len() as u64);
    for (k, v) in &a.counts_by_state {
        e.text(k);
        e.u64(*v);
    }
    e.u64(a.pending_obligations as u64);
    e.u64(a.indeterminate_obligations as u64);
    e.u64(a.total_protected_worlds as u64);
    e.bool(a.writer_poisoned);
    e.bool(a.transport_grants_authority);
    ContentDigest::sha256(&e.finish())
}

fn spend_task_budget(
    limit: &BudgetVector,
    spent: &BudgetVector,
    delta: &BudgetVector,
) -> Result<(BudgetVector, ResourcePressure), DurableTaskError> {
    let mut ledger = BudgetLedger::new(*limit);
    let _ = ledger.spend_vector(spent);
    if let Err(crate::budget::LedgerError::Overdraft {
        dimension,
        requested,
        remaining,
    }) = ledger.spend_vector(delta)
    {
        return Err(DurableTaskError::BudgetOverdraft {
            dimension,
            requested,
            remaining,
        });
    }
    let next_spent = spent
        .checked_add(delta)
        .map_err(|_| DurableTaskError::BudgetOverdraft {
            dimension: BudgetDimension::PrivacyExposure,
            requested: u64::MAX,
            remaining: 0,
        })?;
    if next_spent.privacy_exposure() > limit.privacy_exposure() {
        let req_milli = (delta.privacy_exposure() * 1000.0).ceil().max(1.0) as u64;
        let rem_milli = ((limit.privacy_exposure() - spent.privacy_exposure()).max(0.0) * 1000.0)
            .floor() as u64;
        return Err(DurableTaskError::BudgetOverdraft {
            dimension: BudgetDimension::PrivacyExposure,
            requested: req_milli,
            remaining: rem_milli,
        });
    }
    if next_spent.operator_attention_seconds() > limit.operator_attention_seconds() {
        let req_milli = (delta.operator_attention_seconds() * 1000.0)
            .ceil()
            .max(1.0) as u64;
        let rem_milli = ((limit.operator_attention_seconds() - spent.operator_attention_seconds())
            .max(0.0)
            * 1000.0)
            .floor() as u64;
        return Err(DurableTaskError::BudgetOverdraft {
            dimension: BudgetDimension::OperatorAttentionSeconds,
            requested: req_milli,
            remaining: rem_milli,
        });
    }
    Ok((next_spent, ledger.pressure()))
}

fn genesis_chain_digest() -> ContentDigest {
    ContentDigest::sha256(b"fss.mcp.durable_task_record.v1:genesis")
}

fn encode_task_id(e: &mut CanonicalEncoder, id: &TaskId) {
    e.text(id.as_str());
}

fn decode_task_id(d: &mut CanonicalDecoder<'_>) -> Result<TaskId, DurableTaskError> {
    let text = d
        .text()
        .map_err(|_| DurableTaskError::CorruptJournal("failed decoding TaskId"))?;
    TaskId::new(text).map_err(|_| DurableTaskError::CorruptJournal("invalid TaskId in journal"))
}

fn encode_opt_digest(e: &mut CanonicalEncoder, d: Option<ContentDigest>) {
    match d {
        Some(v) => {
            e.bool(true);
            e.digest(v);
        }
        None => e.bool(false),
    }
}

fn decode_opt_digest(
    d: &mut CanonicalDecoder<'_>,
) -> Result<Option<ContentDigest>, DurableTaskError> {
    let bad = |_| DurableTaskError::CorruptJournal("failed decoding optional digest");
    if d.bool().map_err(bad)? {
        let digest = d.digest().map_err(bad)?;
        if !valid_sha256_nonzero(digest) {
            return Err(DurableTaskError::CorruptJournal(
                "invalid digest in journal",
            ));
        }
        Ok(Some(digest))
    } else {
        Ok(None)
    }
}

fn encode_opt_u64(e: &mut CanonicalEncoder, v: Option<u64>) {
    match v {
        Some(x) => {
            e.bool(true);
            e.u64(x);
        }
        None => e.bool(false),
    }
}

fn decode_opt_u64(d: &mut CanonicalDecoder<'_>) -> Result<Option<u64>, DurableTaskError> {
    let bad = |_| DurableTaskError::CorruptJournal("failed decoding optional u64");
    if d.bool().map_err(bad)? {
        Ok(Some(d.u64().map_err(bad)?))
    } else {
        Ok(None)
    }
}

fn encode_budget_vector(e: &mut CanonicalEncoder, b: &BudgetVector) {
    let mut sub = CanonicalEncoder::new();
    b.encode_to_canonical(&mut sub);
    e.bytes(&sub.finish());
}

fn decode_budget_vector(d: &mut CanonicalDecoder<'_>) -> Result<BudgetVector, DurableTaskError> {
    let raw = d
        .bytes()
        .map_err(|_| DurableTaskError::CorruptJournal("failed decoding BudgetVector bytes"))?;
    BudgetVector::decode_canonical(raw)
        .map_err(|_| DurableTaskError::CorruptJournal("invalid BudgetVector in journal"))
}

fn encode_agent_operation(e: &mut CanonicalEncoder, op: AgentOperation) {
    e.text(op.id());
}

fn decode_agent_operation(
    d: &mut CanonicalDecoder<'_>,
) -> Result<AgentOperation, DurableTaskError> {
    let id = d
        .text()
        .map_err(|_| DurableTaskError::CorruptJournal("failed decoding operation id"))?;
    AgentOperation::ALL_OPERATIONS
        .into_iter()
        .find(|op| op.id() == id)
        .ok_or(DurableTaskError::CorruptJournal(
            "unknown AgentOperation id",
        ))
}

fn encode_knowledge_state(e: &mut CanonicalEncoder, ks: KnowledgeState) {
    ks.encode_canonical(e);
}

fn decode_knowledge_state(
    d: &mut CanonicalDecoder<'_>,
) -> Result<KnowledgeState, DurableTaskError> {
    KnowledgeState::decode_canonical(d)
        .map_err(|_| DurableTaskError::CorruptJournal("unknown KnowledgeState"))
}

fn encode_event(e: &mut CanonicalEncoder, event: &TaskJournalEvent) {
    match event {
        TaskJournalEvent::Staged {
            spec,
            created_at,
            detail_note,
        } => {
            e.tag(1);
            encode_task_id(e, &spec.task_id);
            e.text(&spec.idempotency_key);
            encode_agent_operation(e, spec.operation);
            spec.operation_id.encode_canonical(e);
            e.text(&spec.principal);
            e.u64(spec.capabilities.len() as u64);
            for cap in &spec.capabilities {
                e.text(cap);
            }
            e.text(&spec.privacy_scope);
            e.digest(spec.contract_basis_digest);
            spec.basis_anchor.encode_canonical(e);
            e.digest(spec.input_root);
            spec.policy_epochs.encode(e);
            e.bool(spec.effectful);
            e.u64(spec.initial_obligations.len() as u64);
            for ob in &spec.initial_obligations {
                ob.encode(e);
            }
            e.u64(spec.protected_world_digests.len() as u64);
            for w in &spec.protected_world_digests {
                e.digest(*w);
            }
            encode_budget_vector(e, &spec.budget_limit);
            e.i128(created_at.0);
            e.text(detail_note);
        }
        TaskJournalEvent::Accepted {
            task_id,
            expected_fence,
            at,
            detail_note,
        } => {
            e.tag(2);
            encode_task_id(e, task_id);
            e.u64(*expected_fence);
            e.i128(at.0);
            e.text(detail_note);
        }
        TaskJournalEvent::Started {
            task_id,
            expected_fence,
            at,
            detail_note,
        } => {
            e.tag(3);
            encode_task_id(e, task_id);
            e.u64(*expected_fence);
            e.i128(at.0);
            e.text(detail_note);
        }
        TaskJournalEvent::Checkpointed {
            task_id,
            expected_fence,
            checkpoint,
            budget_delta,
        } => {
            e.tag(4);
            encode_task_id(e, task_id);
            e.u64(*expected_fence);
            checkpoint.encode(e);
            encode_budget_vector(e, budget_delta);
        }
        TaskJournalEvent::Waiting {
            task_id,
            expected_fence,
            at,
            reason,
        } => {
            e.tag(5);
            encode_task_id(e, task_id);
            e.u64(*expected_fence);
            e.i128(at.0);
            e.text(reason);
        }
        TaskJournalEvent::Blocked {
            task_id,
            expected_fence,
            at,
            reason,
        } => {
            e.tag(6);
            encode_task_id(e, task_id);
            e.u64(*expected_fence);
            e.i128(at.0);
            e.text(reason);
        }
        TaskJournalEvent::ObligationUpdated {
            task_id,
            expected_fence,
            obligation_id,
            new_state,
            proof_digest,
            at,
        } => {
            e.tag(7);
            encode_task_id(e, task_id);
            e.u64(*expected_fence);
            obligation_id.encode_canonical(e);
            e.tag(obligation_state_tag(*new_state));
            encode_opt_digest(e, *proof_digest);
            e.i128(at.0);
        }
        TaskJournalEvent::CancelRequested {
            task_id,
            expected_fence,
            at,
            reason,
        } => {
            e.tag(8);
            encode_task_id(e, task_id);
            e.u64(*expected_fence);
            e.i128(at.0);
            e.text(reason);
        }
        TaskJournalEvent::CancelDrained {
            task_id,
            expected_fence,
            at,
            cooperative,
            reason,
        } => {
            e.tag(9);
            encode_task_id(e, task_id);
            e.u64(*expected_fence);
            e.i128(at.0);
            e.bool(*cooperative);
            e.text(reason);
        }
        TaskJournalEvent::Completed {
            task_id,
            expected_fence,
            at,
            result_root,
            knowledge_state,
            detail_note,
        } => {
            e.tag(10);
            encode_task_id(e, task_id);
            e.u64(*expected_fence);
            e.i128(at.0);
            e.digest(*result_root);
            encode_knowledge_state(e, *knowledge_state);
            e.text(detail_note);
        }
        TaskJournalEvent::Failed {
            task_id,
            expected_fence,
            at,
            failure_root,
            panic_quarantined,
            reason,
        } => {
            e.tag(11);
            encode_task_id(e, task_id);
            e.u64(*expected_fence);
            e.i128(at.0);
            e.digest(*failure_root);
            e.bool(*panic_quarantined);
            e.text(reason);
        }
        TaskJournalEvent::MarkedIndeterminate {
            task_id,
            expected_fence,
            at,
            reason,
        } => {
            e.tag(12);
            encode_task_id(e, task_id);
            e.u64(*expected_fence);
            e.i128(at.0);
            e.text(reason);
        }
        TaskJournalEvent::Reconciled {
            task_id,
            expected_fence,
            at,
            disposition,
            reconciliation_root,
            reason,
        } => {
            e.tag(13);
            encode_task_id(e, task_id);
            e.u64(*expected_fence);
            e.i128(at.0);
            e.tag(disposition.tag());
            e.digest(*reconciliation_root);
            e.text(reason);
        }
        TaskJournalEvent::RestartRecovered {
            reopen_at,
            new_global_fence,
        } => {
            e.tag(14);
            e.i128(reopen_at.0);
            e.u64(*new_global_fence);
        }
    }
}

fn decode_event(d: &mut CanonicalDecoder<'_>) -> Result<TaskJournalEvent, DurableTaskError> {
    let bad = |_| DurableTaskError::CorruptJournal("failed decoding TaskJournalEvent");
    let tag = d.tag().map_err(bad)?;
    match tag {
        1 => {
            let task_id = decode_task_id(d)?;
            let idempotency_key = d.text().map_err(bad)?.to_owned();
            let operation = decode_agent_operation(d)?;
            let operation_id = OperationId::decode_canonical(d).map_err(bad)?;
            let principal = d.text().map_err(bad)?.to_owned();
            let cap_len = usize::try_from(d.u64().map_err(bad)?)
                .map_err(|_| DurableTaskError::CorruptJournal("cap count overflow"))?;
            if cap_len > 64 {
                return Err(DurableTaskError::CorruptJournal(
                    "excessive capability count",
                ));
            }
            let mut capabilities = Vec::with_capacity(cap_len);
            for _ in 0..cap_len {
                capabilities.push(d.text().map_err(bad)?.to_owned());
            }
            let privacy_scope = d.text().map_err(bad)?.to_owned();
            let contract_basis_digest = d.digest().map_err(bad)?;
            let basis_anchor = LedgerAnchor::decode_canonical(d).map_err(bad)?;
            let input_root = d.digest().map_err(bad)?;
            let policy_epochs = TaskPolicyEpochs::decode(d)?;
            let effectful = d.bool().map_err(bad)?;
            let ob_len = usize::try_from(d.u64().map_err(bad)?)
                .map_err(|_| DurableTaskError::CorruptJournal("obligation count overflow"))?;
            if ob_len > MAX_OBLIGATIONS_PER_TASK {
                return Err(DurableTaskError::CorruptJournal(
                    "excessive obligation count",
                ));
            }
            let mut initial_obligations = Vec::with_capacity(ob_len);
            for _ in 0..ob_len {
                initial_obligations.push(TaskObligationRecord::decode(d)?);
            }
            let world_len = usize::try_from(d.u64().map_err(bad)?)
                .map_err(|_| DurableTaskError::CorruptJournal("world count overflow"))?;
            if world_len > MAX_PROTECTED_WORLDS_PER_TASK {
                return Err(DurableTaskError::CorruptJournal(
                    "excessive protected world count",
                ));
            }
            let mut protected_world_digests = Vec::with_capacity(world_len);
            for _ in 0..world_len {
                protected_world_digests.push(d.digest().map_err(bad)?);
            }
            let budget_limit = decode_budget_vector(d)?;
            let created_at = TimestampNs(d.i128().map_err(bad)?);
            let detail_note = d.text().map_err(bad)?.to_owned();
            let spec = DurableTaskSpec {
                task_id,
                idempotency_key,
                operation,
                operation_id,
                principal,
                capabilities,
                privacy_scope,
                contract_basis_digest,
                basis_anchor,
                input_root,
                policy_epochs,
                effectful,
                initial_obligations,
                protected_world_digests,
                budget_limit,
            };
            spec.validate()
                .map_err(|_| DurableTaskError::CorruptJournal("invalid staged task spec"))?;
            validate_detail_text(&detail_note, "detail_note")
                .map_err(|_| DurableTaskError::CorruptJournal("invalid detail note"))?;
            Ok(TaskJournalEvent::Staged {
                spec: Box::new(spec),
                created_at,
                detail_note,
            })
        }
        2 => {
            let task_id = decode_task_id(d)?;
            let expected_fence = d.u64().map_err(bad)?;
            let at = TimestampNs(d.i128().map_err(bad)?);
            let detail_note = d.text().map_err(bad)?.to_owned();
            validate_detail_text(&detail_note, "detail_note")
                .map_err(|_| DurableTaskError::CorruptJournal("invalid detail note"))?;
            Ok(TaskJournalEvent::Accepted {
                task_id,
                expected_fence,
                at,
                detail_note,
            })
        }
        3 => {
            let task_id = decode_task_id(d)?;
            let expected_fence = d.u64().map_err(bad)?;
            let at = TimestampNs(d.i128().map_err(bad)?);
            let detail_note = d.text().map_err(bad)?.to_owned();
            validate_detail_text(&detail_note, "detail_note")
                .map_err(|_| DurableTaskError::CorruptJournal("invalid detail note"))?;
            Ok(TaskJournalEvent::Started {
                task_id,
                expected_fence,
                at,
                detail_note,
            })
        }
        4 => {
            let task_id = decode_task_id(d)?;
            let expected_fence = d.u64().map_err(bad)?;
            let checkpoint = TaskCheckpoint::decode(d)?;
            let budget_delta = decode_budget_vector(d)?;
            Ok(TaskJournalEvent::Checkpointed {
                task_id,
                expected_fence,
                checkpoint,
                budget_delta,
            })
        }
        5 => {
            let task_id = decode_task_id(d)?;
            let expected_fence = d.u64().map_err(bad)?;
            let at = TimestampNs(d.i128().map_err(bad)?);
            let reason = d.text().map_err(bad)?.to_owned();
            validate_detail_text(&reason, "reason")
                .map_err(|_| DurableTaskError::CorruptJournal("invalid waiting reason"))?;
            Ok(TaskJournalEvent::Waiting {
                task_id,
                expected_fence,
                at,
                reason,
            })
        }
        6 => {
            let task_id = decode_task_id(d)?;
            let expected_fence = d.u64().map_err(bad)?;
            let at = TimestampNs(d.i128().map_err(bad)?);
            let reason = d.text().map_err(bad)?.to_owned();
            validate_detail_text(&reason, "reason")
                .map_err(|_| DurableTaskError::CorruptJournal("invalid blocked reason"))?;
            Ok(TaskJournalEvent::Blocked {
                task_id,
                expected_fence,
                at,
                reason,
            })
        }
        7 => {
            let task_id = decode_task_id(d)?;
            let expected_fence = d.u64().map_err(bad)?;
            let obligation_id = ObligationId::decode_canonical(d).map_err(bad)?;
            let new_state = obligation_state_from_tag(d.tag().map_err(bad)?)?;
            let proof_digest = decode_opt_digest(d)?;
            let at = TimestampNs(d.i128().map_err(bad)?);
            Ok(TaskJournalEvent::ObligationUpdated {
                task_id,
                expected_fence,
                obligation_id,
                new_state,
                proof_digest,
                at,
            })
        }
        8 => {
            let task_id = decode_task_id(d)?;
            let expected_fence = d.u64().map_err(bad)?;
            let at = TimestampNs(d.i128().map_err(bad)?);
            let reason = d.text().map_err(bad)?.to_owned();
            validate_detail_text(&reason, "reason")
                .map_err(|_| DurableTaskError::CorruptJournal("invalid cancel reason"))?;
            Ok(TaskJournalEvent::CancelRequested {
                task_id,
                expected_fence,
                at,
                reason,
            })
        }
        9 => {
            let task_id = decode_task_id(d)?;
            let expected_fence = d.u64().map_err(bad)?;
            let at = TimestampNs(d.i128().map_err(bad)?);
            let cooperative = d.bool().map_err(bad)?;
            let reason = d.text().map_err(bad)?.to_owned();
            validate_detail_text(&reason, "reason")
                .map_err(|_| DurableTaskError::CorruptJournal("invalid cancel drain reason"))?;
            Ok(TaskJournalEvent::CancelDrained {
                task_id,
                expected_fence,
                at,
                cooperative,
                reason,
            })
        }
        10 => {
            let task_id = decode_task_id(d)?;
            let expected_fence = d.u64().map_err(bad)?;
            let at = TimestampNs(d.i128().map_err(bad)?);
            let result_root = d.digest().map_err(bad)?;
            if !valid_sha256_nonzero(result_root) {
                return Err(DurableTaskError::CorruptJournal("invalid result root"));
            }
            let knowledge_state = decode_knowledge_state(d)?;
            let detail_note = d.text().map_err(bad)?.to_owned();
            validate_detail_text(&detail_note, "detail_note")
                .map_err(|_| DurableTaskError::CorruptJournal("invalid completion note"))?;
            Ok(TaskJournalEvent::Completed {
                task_id,
                expected_fence,
                at,
                result_root,
                knowledge_state,
                detail_note,
            })
        }
        11 => {
            let task_id = decode_task_id(d)?;
            let expected_fence = d.u64().map_err(bad)?;
            let at = TimestampNs(d.i128().map_err(bad)?);
            let failure_root = d.digest().map_err(bad)?;
            if !valid_sha256_nonzero(failure_root) {
                return Err(DurableTaskError::CorruptJournal("invalid failure root"));
            }
            let panic_quarantined = d.bool().map_err(bad)?;
            let reason = d.text().map_err(bad)?.to_owned();
            validate_detail_text(&reason, "reason")
                .map_err(|_| DurableTaskError::CorruptJournal("invalid failure reason"))?;
            Ok(TaskJournalEvent::Failed {
                task_id,
                expected_fence,
                at,
                failure_root,
                panic_quarantined,
                reason,
            })
        }
        12 => {
            let task_id = decode_task_id(d)?;
            let expected_fence = d.u64().map_err(bad)?;
            let at = TimestampNs(d.i128().map_err(bad)?);
            let reason = d.text().map_err(bad)?.to_owned();
            validate_detail_text(&reason, "reason")
                .map_err(|_| DurableTaskError::CorruptJournal("invalid indeterminate reason"))?;
            Ok(TaskJournalEvent::MarkedIndeterminate {
                task_id,
                expected_fence,
                at,
                reason,
            })
        }
        13 => {
            let task_id = decode_task_id(d)?;
            let expected_fence = d.u64().map_err(bad)?;
            let at = TimestampNs(d.i128().map_err(bad)?);
            let disposition = ReconciledDisposition::from_tag(d.tag().map_err(bad)?)?;
            let reconciliation_root = d.digest().map_err(bad)?;
            if !valid_sha256_nonzero(reconciliation_root) {
                return Err(DurableTaskError::CorruptJournal(
                    "invalid reconciliation root",
                ));
            }
            let reason = d.text().map_err(bad)?.to_owned();
            validate_detail_text(&reason, "reason")
                .map_err(|_| DurableTaskError::CorruptJournal("invalid reconciliation reason"))?;
            Ok(TaskJournalEvent::Reconciled {
                task_id,
                expected_fence,
                at,
                disposition,
                reconciliation_root,
                reason,
            })
        }
        14 => {
            let reopen_at = TimestampNs(d.i128().map_err(bad)?);
            let new_global_fence = d.u64().map_err(bad)?;
            Ok(TaskJournalEvent::RestartRecovered {
                reopen_at,
                new_global_fence,
            })
        }
        _ => Err(DurableTaskError::CorruptJournal(
            "unknown journal event tag",
        )),
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn task_state_tag_round_trips_every_variant() {
        let states = [
            DurableTaskState::Staged,
            DurableTaskState::Accepted,
            DurableTaskState::Running,
            DurableTaskState::Waiting,
            DurableTaskState::Blocked,
            DurableTaskState::Cancelling,
            DurableTaskState::Completed,
            DurableTaskState::Cancelled,
            DurableTaskState::Failed,
            DurableTaskState::PanickedQuarantined,
            DurableTaskState::Indeterminate,
            DurableTaskState::ReconciledTerminal,
        ];
        for s in states {
            assert_eq!(DurableTaskState::from_tag(s.tag()), Ok(s));
        }
        assert!(DurableTaskState::from_tag(0).is_err());
        assert!(DurableTaskState::from_tag(99).is_err());

        let outcomes = [
            TaskEffectOutcome::None,
            TaskEffectOutcome::Prepared,
            TaskEffectOutcome::Dispatched,
            TaskEffectOutcome::Verified,
            TaskEffectOutcome::Failed,
            TaskEffectOutcome::Cancelled,
            TaskEffectOutcome::Indeterminate,
        ];
        for o in outcomes {
            assert_eq!(TaskEffectOutcome::from_tag(o.tag()), Ok(o));
        }
        assert!(TaskEffectOutcome::from_tag(77).is_err());
    }
}
