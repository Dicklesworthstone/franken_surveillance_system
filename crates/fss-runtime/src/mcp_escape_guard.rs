#![forbid(unsafe_code)]
//! Closed-world MCP escape-hatch prohibition guard (`FSS-180`, `fss-x4a.25.5`;
//! `docs/deep-dives/FASTMCP_RUST.md §3`, `INV-099`, `INV-105`, `INV-108`, `INV-115`,
//! `TEST-AGENT-TRANSPORT/TAINT`, `GATE-115`).
//!
//! Enforces a fail-closed, deterministic policy and invocation boundary across MCP, CLI,
//! and library presentation surfaces prohibiting all seven generic escape-hatch families:
//!
//! 1. **Generic shell / subprocess execution** (`GenericShell`);
//! 2. **Generic SQL / raw database execution** (`GenericSql`);
//! 3. **Generic vendor RPC / raw device / cloud-token passthrough** (`GenericVendorRpc`);
//! 4. **Generic codec / FFmpeg / raw bitstream execution** (`GenericCodecEscape`);
//! 5. **Generic model / raw prompt / floating-weight execution** (`GenericModelEscape`);
//! 6. **Generic drone / UAV / raw PTZ byte / actuator control** (`GenericDroneActuator`);
//! 7. **Generic raw filesystem / object-store / path-traversal access** (`GenericObjectFs`).
//!
//! Guarantees:
//! - **Closed-world 14-operation allowlist (`INV-099`, `INV-115`):** only exact registered
//!   `fss/1` operations (`AgentOperation::ALL_OPERATIONS`, `AOP-001..AOP-014`) are admitted.
//!   Unregistered tools, alias wrappers, or smuggled escape arguments fail closed.
//! - **Orthogonal non-collapsed states (`INV-105`):** guard lifecycle (`Active | Cancelling |
//!   Cancelled | Indeterminate | ReconciledTerminal | Quarantined`), verdict
//!   (`EscapeGuardVerdict`), `KnowledgeState`, `ProvenanceClass::Policy`, and
//!   `EscapeAccessTransform` remain distinct typed fields.
//! - **Protected possible worlds & obligations preserved (`INV-108`):** `protected_world_digests`
//!   and `owned_obligations` survive refusals, privacy redaction, cancellation, and cold reopen.
//! - **Zero secrets, zero ambient authority:** secret-like substrings and ambient wildcard
//!   capabilities (`*`, `admin`, `root`, `all`) are rejected fail-closed without ever echoing
//!   sensitive caller values into diagnostics, receipts, or journals.
//! - **Hash-chained tamper-evident decision journal:** every evaluation seals a canonical binary
//!   record verifiable from genesis on cold reopen with rollback pin detection.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use fss_core::agent_operation::AgentOperation;
use fss_core::agent_response::ResponseSafeRetry;
use fss_core::json_input::MAX_MCP_TOOL_OUTPUT_BYTES;
use fss_core::{
    BudgetDimension, BudgetVector, CanonicalDecode, CanonicalDecoder, CanonicalEncode,
    CanonicalEncoder, ContentDigest, DigestAlgorithm, KnowledgeState, LedgerAnchor, ObligationId,
    ProvenanceClass, ResourcePressure, TimestampNs,
};

use crate::budget::BudgetLedger;
use crate::cancellation::CancelOutcome;
use crate::mcp_task::{ReconciledDisposition, TaskPolicyEpochs};

/// Registered digest domain for immutable MCP escape-hatch guard policies
/// (`SCHEMA-DOMAIN-MCP-ESCAPE-POLICY-001`).
pub const MCP_ESCAPE_POLICY_DOMAIN: &str = "fss.mcp.escape_hatch_policy.v1";

/// Registered digest domain for hash-chained MCP escape-hatch evaluation decisions
/// (`SCHEMA-DOMAIN-MCP-ESCAPE-DECISION-001`).
pub const MCP_ESCAPE_DECISION_DOMAIN: &str = "fss.mcp.escape_hatch_decision.v1";

/// Registered digest domain for sealed MCP escape-hatch guard audits
/// (`SCHEMA-DOMAIN-MCP-ESCAPE-AUDIT-001`).
pub const MCP_ESCAPE_AUDIT_DOMAIN: &str = "fss.mcp.escape_hatch_audit.v1";

/// Canonical binary format version for escape-hatch journal records.
pub const MCP_ESCAPE_FORMAT_VERSION: u32 = 1;

/// Maximum serialized decision journal records retained in one guard instance.
pub const MAX_ESCAPE_JOURNAL_RECORDS: usize = 8_192;

/// Maximum serialized byte size of one canonical journal record (64 KiB).
pub const MAX_ESCAPE_RECORD_BYTES: usize = 64 * 1024;

/// Maximum argument entries permitted on one MCP invocation.
pub const MAX_INVOCATION_ARGS: usize = 64;

/// Maximum byte length of a bounded identifier or key.
pub const MAX_KEY_BYTES: usize = 128;

/// Maximum byte length of a single argument value inspected by the guard.
pub const MAX_ARG_VALUE_BYTES: usize = 8 * 1024;

/// Maximum protected possible worlds attached to one invocation.
pub const MAX_PROTECTED_WORLDS: usize = 32;

/// Maximum owned obligations attached to one invocation.
pub const MAX_OBLIGATIONS: usize = 32;

/// Maximum capabilities listed on one invocation.
pub const MAX_CAPABILITIES: usize = 64;

/// All 14 canonical MCP tool names aligned 1:1 with `AgentOperation::ALL_OPERATIONS`
/// (`AOP-001..AOP-014` in `crates/fss-cli/src/crosswalk.rs`).
pub const CANONICAL_MCP_TOOL_NAMES: [(&str, AgentOperation); 14] = [
    ("session_open", AgentOperation::SessionOpen),
    ("session_resume", AgentOperation::SessionResume),
    ("session_orient", AgentOperation::SessionOrient),
    ("session_follow", AgentOperation::SessionFollow),
    ("query", AgentOperation::Query),
    ("investigate", AgentOperation::Investigate),
    ("plan", AgentOperation::Plan),
    ("commit", AgentOperation::Commit),
    ("wait", AgentOperation::Wait),
    ("cancel", AgentOperation::Cancel),
    ("explain", AgentOperation::Explain),
    ("handoff", AgentOperation::Handoff),
    ("feedback", AgentOperation::Feedback),
    ("doctor", AgentOperation::Doctor),
];

/// Resolves an exact canonical MCP tool name (or canonical `fss/1` dotted name like `session.open`)
/// to its registered [`AgentOperation`]. Never performs fuzzy or prefix matching.
#[must_use]
pub fn resolve_registered_operation(tool_name: &str) -> Option<AgentOperation> {
    for (mcp_name, op) in CANONICAL_MCP_TOOL_NAMES {
        if tool_name == mcp_name || tool_name == op.name() {
            return Some(op);
        }
    }
    None
}

/// Canonical MCP tool name for a registered [`AgentOperation`].
#[must_use]
pub const fn canonical_mcp_tool_name(op: AgentOperation) -> &'static str {
    match op {
        AgentOperation::SessionOpen => "session_open",
        AgentOperation::SessionResume => "session_resume",
        AgentOperation::SessionOrient => "session_orient",
        AgentOperation::SessionFollow => "session_follow",
        AgentOperation::Query => "query",
        AgentOperation::Investigate => "investigate",
        AgentOperation::Plan => "plan",
        AgentOperation::Commit => "commit",
        AgentOperation::Wait => "wait",
        AgentOperation::Cancel => "cancel",
        AgentOperation::Explain => "explain",
        AgentOperation::Handoff => "handoff",
        AgentOperation::Feedback => "feedback",
        AgentOperation::Doctor => "doctor",
    }
}

/// Seven prohibited generic escape-hatch families (`FSS-180`, `FASTMCP_RUST.md §3`).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum EscapeHatchClass {
    /// Generic shell, subprocess, PTY, or command interpreter execution.
    GenericShell,
    /// Generic SQL or arbitrary database query/DDL execution.
    GenericSql,
    /// Generic vendor RPC, raw HTTP/RTSP/ONVIF/ISAPI passthrough, or cloud token proxy.
    GenericVendorRpc,
    /// Generic codec, FFmpeg/GStreamer/libav, or raw bitstream decoder execution.
    GenericCodecEscape,
    /// Generic model execution, raw prompt/VLM trigger, or floating `"latest"` weight download.
    GenericModelEscape,
    /// Generic drone/UAV/MAVLink flight control or raw PTZ/motor/GPIO/siren actuation.
    GenericDroneActuator,
    /// Generic arbitrary filesystem or raw object-store read/write/delete or path traversal.
    GenericObjectFs,
}

impl EscapeHatchClass {
    /// All seven prohibited classes in canonical order.
    pub const ALL: [Self; 7] = [
        Self::GenericShell,
        Self::GenericSql,
        Self::GenericVendorRpc,
        Self::GenericCodecEscape,
        Self::GenericModelEscape,
        Self::GenericDroneActuator,
        Self::GenericObjectFs,
    ];

    /// Stable canonical string identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GenericShell => "generic_shell",
            Self::GenericSql => "generic_sql",
            Self::GenericVendorRpc => "generic_vendor_rpc",
            Self::GenericCodecEscape => "generic_codec_escape",
            Self::GenericModelEscape => "generic_model_escape",
            Self::GenericDroneActuator => "generic_drone_actuator",
            Self::GenericObjectFs => "generic_object_fs",
        }
    }

    /// Stable canonical error code for this escape-hatch family.
    #[must_use]
    pub const fn stable_code(self) -> &'static str {
        match self {
            Self::GenericShell => "ERR-MCP-ESCAPE-SHELL-001",
            Self::GenericSql => "ERR-MCP-ESCAPE-SQL-001",
            Self::GenericVendorRpc => "ERR-MCP-ESCAPE-VENDOR-001",
            Self::GenericCodecEscape => "ERR-MCP-ESCAPE-CODEC-001",
            Self::GenericModelEscape => "ERR-MCP-ESCAPE-MODEL-001",
            Self::GenericDroneActuator => "ERR-MCP-ESCAPE-DRONE-001",
            Self::GenericObjectFs => "ERR-MCP-ESCAPE-FS-001",
        }
    }

    /// Canonical wire tag (`1..=7`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::GenericShell => 1,
            Self::GenericSql => 2,
            Self::GenericVendorRpc => 3,
            Self::GenericCodecEscape => 4,
            Self::GenericModelEscape => 5,
            Self::GenericDroneActuator => 6,
            Self::GenericObjectFs => 7,
        }
    }

    /// Decodes an [`EscapeHatchClass`] from its canonical wire tag.
    pub fn from_tag(tag: u8) -> Result<Self, EscapeGuardError> {
        match tag {
            1 => Ok(Self::GenericShell),
            2 => Ok(Self::GenericSql),
            3 => Ok(Self::GenericVendorRpc),
            4 => Ok(Self::GenericCodecEscape),
            5 => Ok(Self::GenericModelEscape),
            6 => Ok(Self::GenericDroneActuator),
            7 => Ok(Self::GenericObjectFs),
            _ => Err(EscapeGuardError::CorruptJournal(
                "unknown EscapeHatchClass tag",
            )),
        }
    }
}

/// Non-collapsed lifecycle state of the escape-hatch guard engine.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum EscapeGuardState {
    /// Actively enforcing closed-world admission.
    Active,
    /// Cooperative cancellation requested; draining before terminal close.
    Cancelling,
    /// Cleanly drained and closed via cooperative cancellation.
    Cancelled,
    /// Drain failed or timed out; explicit reconciliation required.
    Indeterminate,
    /// Formerly `Indeterminate` guard reconciled terminally with proof.
    ReconciledTerminal,
    /// Permanently quarantined after invariant or tamper fault.
    Quarantined,
}

impl EscapeGuardState {
    /// Canonical string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Cancelling => "cancelling",
            Self::Cancelled => "cancelled",
            Self::Indeterminate => "indeterminate",
            Self::ReconciledTerminal => "reconciled_terminal",
            Self::Quarantined => "quarantined",
        }
    }

    /// Returns `true` when no further invocations may be evaluated.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Cancelled | Self::ReconciledTerminal | Self::Quarantined
        )
    }

    /// Canonical wire tag (`1..=6`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Active => 1,
            Self::Cancelling => 2,
            Self::Cancelled => 3,
            Self::Indeterminate => 4,
            Self::ReconciledTerminal => 5,
            Self::Quarantined => 6,
        }
    }

    /// Decodes an [`EscapeGuardState`] from its canonical wire tag (`1..=6`).
    pub fn from_tag(tag: u8) -> Result<Self, EscapeGuardError> {
        match tag {
            1 => Ok(Self::Active),
            2 => Ok(Self::Cancelling),
            3 => Ok(Self::Cancelled),
            4 => Ok(Self::Indeterminate),
            5 => Ok(Self::ReconciledTerminal),
            6 => Ok(Self::Quarantined),
            _ => Err(EscapeGuardError::CorruptJournal(
                "unknown EscapeGuardState tag",
            )),
        }
    }
}

/// Non-collapsed verdict of one surface or invocation check.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum EscapeGuardVerdict {
    /// Registered `fss/1` surface/invocation passed closed-world and escape-hatch gates.
    Admitted,
    /// Refused because a prohibited escape-hatch class was detected.
    RefusedEscapeHatch(EscapeHatchClass),
    /// Refused because the tool name is not in the closed 14-operation registry or mismatches claimed op.
    RefusedUnregisteredSurface,
    /// Refused because untrusted control text attempted effectful or authority-escalating dispatch.
    RefusedTaintedEscalation,
    /// Refused because secret-like material or ambient wildcard capability was supplied.
    RefusedSecretOrAmbientAuthority,
}

impl EscapeGuardVerdict {
    /// Stable canonical string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admitted => "admitted",
            Self::RefusedEscapeHatch(c) => c.as_str(),
            Self::RefusedUnregisteredSurface => "refused_unregistered_surface",
            Self::RefusedTaintedEscalation => "refused_tainted_escalation",
            Self::RefusedSecretOrAmbientAuthority => "refused_secret_or_ambient_authority",
        }
    }

    /// Stable machine error/status code.
    #[must_use]
    pub const fn stable_code(self) -> &'static str {
        match self {
            Self::Admitted => "OK-MCP-SURFACE-ADMITTED-001",
            Self::RefusedEscapeHatch(c) => c.stable_code(),
            Self::RefusedUnregisteredSurface => "ERR-MCP-ESCAPE-UNREGISTERED-001",
            Self::RefusedTaintedEscalation => "ERR-MCP-ESCAPE-TAINT-001",
            Self::RefusedSecretOrAmbientAuthority => "ERR-MCP-ESCAPE-AUTH-SECRET-001",
        }
    }

    /// Safe retry guidance for agents/operators.
    #[must_use]
    pub const fn safe_retry(self) -> ResponseSafeRetry {
        match self {
            Self::Admitted => ResponseSafeRetry::NotApplicable,
            Self::RefusedEscapeHatch(_)
            | Self::RefusedUnregisteredSurface
            | Self::RefusedTaintedEscalation
            | Self::RefusedSecretOrAmbientAuthority => ResponseSafeRetry::No,
        }
    }

    /// Bounded recovery guidance.
    #[must_use]
    pub const fn recovery_guidance(self) -> &'static str {
        match self {
            Self::Admitted => {
                "admitted under closed-world fss/1 surface; transport grants zero authority"
            }
            Self::RefusedEscapeHatch(_) => {
                "prohibited generic escape hatch refused; use one of the 14 registered fss/1 semantic operations with typed witness inputs"
            }
            Self::RefusedUnregisteredSurface => {
                "unregistered or mismatched MCP tool refused; inspect crosswalk for AOP-001..AOP-014"
            }
            Self::RefusedTaintedEscalation => {
                "untrusted control text cannot trigger effects or escape boundaries; revalidate via authoritative evidence"
            }
            Self::RefusedSecretOrAmbientAuthority => {
                "secret-like value or ambient wildcard capability refused; supply explicit narrowed non-secret capability scope"
            }
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Admitted => 0,
            Self::RefusedEscapeHatch(c) => c.tag(),
            Self::RefusedUnregisteredSurface => 20,
            Self::RefusedTaintedEscalation => 21,
            Self::RefusedSecretOrAmbientAuthority => 22,
        }
    }

    fn from_tag(tag: u8) -> Result<Self, EscapeGuardError> {
        match tag {
            0 => Ok(Self::Admitted),
            1..=7 => Ok(Self::RefusedEscapeHatch(EscapeHatchClass::from_tag(tag)?)),
            20 => Ok(Self::RefusedUnregisteredSurface),
            21 => Ok(Self::RefusedTaintedEscalation),
            22 => Ok(Self::RefusedSecretOrAmbientAuthority),
            _ => Err(EscapeGuardError::CorruptJournal(
                "unknown EscapeGuardVerdict tag",
            )),
        }
    }
}

/// Orthogonal access transform applied when projecting a guard decision.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum EscapeAccessTransform {
    /// Full authorized owner projection.
    UnredactedScoped,
    /// Narrowed viewer privacy scope: detail notes redacted, protected worlds and class preserved.
    PrivacyRedacted,
    /// Read-only auditor projection.
    CapabilityRestricted,
}

impl EscapeAccessTransform {
    /// Stable canonical string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnredactedScoped => "unredacted_scoped",
            Self::PrivacyRedacted => "privacy_redacted",
            Self::CapabilityRestricted => "capability_restricted",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::UnredactedScoped => 1,
            Self::PrivacyRedacted => 2,
            Self::CapabilityRestricted => 3,
        }
    }

    fn from_tag(tag: u8) -> Result<Self, EscapeGuardError> {
        match tag {
            1 => Ok(Self::UnredactedScoped),
            2 => Ok(Self::PrivacyRedacted),
            3 => Ok(Self::CapabilityRestricted),
            _ => Err(EscapeGuardError::CorruptJournal(
                "unknown EscapeAccessTransform tag",
            )),
        }
    }
}

/// Independently retainable pin to one committed escape-guard journal record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EscapeJournalPin {
    /// 1-based monotonic sequence number.
    pub sequence: u64,
    /// SHA-256 digest of the canonical decision record bytes at `sequence`.
    pub record_digest: ContentDigest,
}

/// Typed fail-closed errors returned by [`McpEscapeHatchGuard`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EscapeGuardError {
    /// Input field was empty, control-bearing, zero digest, or exceeded hard bounds.
    InvalidInput {
        /// Bounded static field name (never echoes caller input).
        field: &'static str,
    },
    /// Secret-like material rejected without echoing its value.
    SecretRejected {
        /// Bounded static field name.
        field: &'static str,
    },
    /// Same idempotency key was reused with conflicting invocation specification.
    IdempotencyConflict,
    /// Contract basis digest mismatch.
    StaleContractBasis,
    /// Policy epoch below guard policy minimum or zero.
    StalePolicyEpoch,
    /// Timestamp regressed relative to last guard timestamp.
    ClockRegression {
        /// Previous monotonic timestamp.
        previous: TimestampNs,
        /// Rejected timestamp.
        observed: TimestampNs,
    },
    /// Work spend exceeded the guard's multidimensional budget envelope.
    BudgetOverdraft {
        /// Exhausted dimension.
        dimension: BudgetDimension,
        /// Requested spend.
        requested: u64,
        /// Remaining allowance.
        remaining: u64,
    },
    /// Guard is not in a legal lifecycle state for this action.
    InvalidState {
        /// Current guard state.
        state: EscapeGuardState,
        /// Rejected action name.
        action: &'static str,
    },
    /// Projected decision exceeded caller or MCP wire byte ceiling without truncation.
    OutputBudgetExceeded {
        /// Actual serialized bytes.
        actual_bytes: usize,
        /// Enforced maximum ceiling.
        max_bytes: usize,
    },
    /// Journal capacity reached `MAX_ESCAPE_JOURNAL_RECORDS`.
    CapacityExceeded(&'static str),
    /// Journal record failed canonical decode, hash-chain, or policy-digest verification.
    CorruptJournal(&'static str),
    /// Retained minimum pin is absent from reopened journal (rollback attack).
    PinMismatch,
    /// Standalone decision or audit verification failed.
    Tampered(&'static str),
}

impl EscapeGuardError {
    /// Stable registered machine error code.
    #[must_use]
    pub const fn stable_code(&self) -> &'static str {
        match self {
            Self::InvalidInput { .. } => "ERR-MCP-ESCAPE-INVALID-INPUT-001",
            Self::SecretRejected { .. } => "ERR-MCP-ESCAPE-SECRET-REJECTED-001",
            Self::IdempotencyConflict => "ERR-IDEMPOTENCY-CONFLICT-001",
            Self::StaleContractBasis => "ERR-MCP-ESCAPE-STALE-BASIS-001",
            Self::StalePolicyEpoch => "ERR-MCP-ESCAPE-STALE-EPOCH-001",
            Self::ClockRegression { .. } => "ERR-MCP-ESCAPE-CLOCK-REGRESSION-001",
            Self::BudgetOverdraft { .. } => "ERR-MCP-ESCAPE-BUDGET-EXCEEDED-001",
            Self::InvalidState { .. } => "ERR-MCP-ESCAPE-INVALID-STATE-001",
            Self::OutputBudgetExceeded { .. } => "ERR-MCP-ESCAPE-OUTPUT-CEILING-001",
            Self::CapacityExceeded(_) => "ERR-MCP-ESCAPE-CAPACITY-001",
            Self::CorruptJournal(_) => "ERR-MCP-ESCAPE-CORRUPT-JOURNAL-001",
            Self::PinMismatch => "ERR-MCP-ESCAPE-PIN-MISMATCH-001",
            Self::Tampered(_) => "ERR-MCP-ESCAPE-TAMPERED-001",
        }
    }
}

impl fmt::Display for EscapeGuardError {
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
            Self::IdempotencyConflict => write!(
                f,
                "{}: idempotency key already bound to different invocation",
                self.stable_code()
            ),
            Self::StaleContractBasis => {
                write!(f, "{}: contract basis digest mismatch", self.stable_code())
            }
            Self::StalePolicyEpoch => {
                write!(f, "{}: stale or unpinned policy epoch", self.stable_code())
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
            Self::InvalidState { state, action } => write!(
                f,
                "{}: cannot execute '{action}' while guard is '{}'",
                self.stable_code(),
                state.as_str()
            ),
            Self::OutputBudgetExceeded {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "{}: decision JSON size {actual_bytes} exceeds ceiling {max_bytes} without truncation",
                self.stable_code()
            ),
            Self::CapacityExceeded(msg) => write!(f, "{}: {msg}", self.stable_code()),
            Self::CorruptJournal(msg) => {
                write!(
                    f,
                    "{}: corrupt escape-guard journal: {msg}",
                    self.stable_code()
                )
            }
            Self::PinMismatch => write!(
                f,
                "{}: retained minimum pin missing from recovered escape-guard journal",
                self.stable_code()
            ),
            Self::Tampered(msg) => {
                write!(f, "{}: verification failed: {msg}", self.stable_code())
            }
        }
    }
}

impl std::error::Error for EscapeGuardError {}

/// Immutable pinned policy governing one [`McpEscapeHatchGuard`].
#[derive(Clone, Debug, PartialEq)]
pub struct McpEscapeHatchPolicy {
    /// Immutable policy generation identifier (nonzero, no `"latest"`).
    pub policy_generation: String,
    /// Negotiated `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Minimum pinned policy epochs accepted by this guard.
    pub minimum_epochs: TaskPolicyEpochs,
    /// Canonical privacy scope owned by this guard.
    pub owner_privacy_scope: String,
    /// Multidimensional budget limit across all evaluations in this guard session.
    pub budget_limit: BudgetVector,
    /// Maximum output JSON bytes per decision projection (`<= MAX_MCP_TOOL_OUTPUT_BYTES`).
    pub max_output_bytes: usize,
    /// Mandatory lock: transport/guard never grants effect authority.
    pub transport_grants_authority: bool,
    /// Mandatory lock: no escape hatch may ever be enabled via policy.
    pub allows_escape_hatch: bool,
}

impl McpEscapeHatchPolicy {
    /// Validates all hard bounds, non-latest generation rules, and mandatory locks.
    pub fn validate(&self) -> Result<(), EscapeGuardError> {
        validate_short_text(&self.policy_generation, "policy_generation")?;
        if contains_latest_token(&self.policy_generation) {
            return Err(EscapeGuardError::StalePolicyEpoch);
        }
        validate_short_text(&self.owner_privacy_scope, "owner_privacy_scope")?;
        if !valid_sha256_nonzero(self.contract_basis_digest) {
            return Err(EscapeGuardError::InvalidInput {
                field: "contract_basis_digest",
            });
        }
        self.minimum_epochs
            .validate()
            .map_err(|_| EscapeGuardError::StalePolicyEpoch)?;
        if self.max_output_bytes == 0 || self.max_output_bytes > MAX_MCP_TOOL_OUTPUT_BYTES {
            return Err(EscapeGuardError::InvalidInput {
                field: "max_output_bytes",
            });
        }
        if self.transport_grants_authority || self.allows_escape_hatch {
            return Err(EscapeGuardError::InvalidInput {
                field: "mandatory_non_escape_locks",
            });
        }
        Ok(())
    }

    /// Computes the canonical domain-separated policy digest (`SCHEMA-DOMAIN-MCP-ESCAPE-POLICY-001`).
    #[must_use]
    pub fn policy_digest(&self) -> ContentDigest {
        let mut e = CanonicalEncoder::new();
        e.text(MCP_ESCAPE_POLICY_DOMAIN);
        e.u32(MCP_ESCAPE_FORMAT_VERSION);
        e.text(&self.policy_generation);
        e.digest(self.contract_basis_digest);
        e.u64(self.minimum_epochs.schema_epoch);
        e.u64(self.minimum_epochs.adapter_epoch);
        e.u64(self.minimum_epochs.model_epoch);
        e.u64(self.minimum_epochs.calibration_epoch);
        e.u64(self.minimum_epochs.policy_epoch);
        e.text(&self.owner_privacy_scope);
        encode_budget_vector(&mut e, &self.budget_limit);
        e.u64(self.max_output_bytes as u64);
        e.bool(self.transport_grants_authority);
        e.bool(self.allows_escape_hatch);
        ContentDigest::sha256(&e.finish())
    }
}

/// Static tool/method surface descriptor checked before admitting any MCP tool registration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct McpSurfaceDescriptor {
    /// Proposed MCP tool name.
    pub tool_name: String,
    /// Optional alias names exposed by the transport.
    pub aliases: Vec<String>,
    /// Claimed canonical `fss/1` operation (`None` if transport tried to invent a non-registry verb).
    pub claimed_operation: Option<AgentOperation>,
    /// Whether the descriptor claims effect authority.
    pub declares_effectful: bool,
    /// Declared top-level input parameter names.
    pub parameter_names: Vec<String>,
    /// Bounded human/machine description.
    pub description: String,
}

/// Outcome of validating a static [`McpSurfaceDescriptor`] against closed-world `FSS-180` rules.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SurfaceRegistrationVerdict {
    /// Checked tool name.
    pub tool_name: String,
    /// Resolved canonical operation, if admitted.
    pub resolved_operation: Option<AgentOperation>,
    /// Primary fail-closed verdict.
    pub verdict: EscapeGuardVerdict,
    /// All prohibited escape-hatch classes detected in name, aliases, parameters, or description.
    pub detected_classes: Vec<EscapeHatchClass>,
    /// Stable error or admission code.
    pub stable_code: &'static str,
    /// Mandatory non-escape lock.
    pub allows_escape_hatch: bool,
}

/// Statically validates whether a candidate MCP tool descriptor may be registered on the surface.
///
/// Fails closed if:
/// - any prohibited escape-hatch pattern appears in tool name, aliases, parameter keys, or description;
/// - the tool name does not exactly match one of the 14 registered `fss/1` operations;
/// - `claimed_operation` disagrees with the resolved registry operation; or
/// - `declares_effectful` is `true` for a non-effectful `fss/1` operation.
#[must_use]
pub fn evaluate_surface_descriptor(desc: &McpSurfaceDescriptor) -> SurfaceRegistrationVerdict {
    let mut classes = BTreeSet::new();
    scan_identifier_for_escapes(&desc.tool_name, &mut classes);
    for alias in &desc.aliases {
        scan_identifier_for_escapes(alias, &mut classes);
    }
    for param in &desc.parameter_names {
        scan_identifier_for_escapes(param, &mut classes);
    }
    scan_text_for_escapes(&desc.description, &mut classes);

    let detected_classes: Vec<EscapeHatchClass> = classes.into_iter().collect();
    if let Some(&first) = detected_classes.first() {
        let verdict = EscapeGuardVerdict::RefusedEscapeHatch(first);
        return SurfaceRegistrationVerdict {
            tool_name: desc.tool_name.clone(),
            resolved_operation: None,
            verdict,
            detected_classes,
            stable_code: verdict.stable_code(),
            allows_escape_hatch: false,
        };
    }

    if contains_secret_marker(&desc.tool_name) || contains_secret_marker(&desc.description) {
        let verdict = EscapeGuardVerdict::RefusedSecretOrAmbientAuthority;
        return SurfaceRegistrationVerdict {
            tool_name: desc.tool_name.clone(),
            resolved_operation: None,
            verdict,
            detected_classes: Vec::new(),
            stable_code: verdict.stable_code(),
            allows_escape_hatch: false,
        };
    }

    let Some(resolved) = resolve_registered_operation(&desc.tool_name) else {
        let verdict = EscapeGuardVerdict::RefusedUnregisteredSurface;
        return SurfaceRegistrationVerdict {
            tool_name: desc.tool_name.clone(),
            resolved_operation: None,
            verdict,
            detected_classes: Vec::new(),
            stable_code: verdict.stable_code(),
            allows_escape_hatch: false,
        };
    };

    if desc.claimed_operation != Some(resolved) {
        let verdict = EscapeGuardVerdict::RefusedUnregisteredSurface;
        return SurfaceRegistrationVerdict {
            tool_name: desc.tool_name.clone(),
            resolved_operation: None,
            verdict,
            detected_classes: Vec::new(),
            stable_code: verdict.stable_code(),
            allows_escape_hatch: false,
        };
    }

    // Aliases cannot smuggle unregistered verbs either.
    if desc
        .aliases
        .iter()
        .any(|a| resolve_registered_operation(a) != Some(resolved))
    {
        let verdict = EscapeGuardVerdict::RefusedUnregisteredSurface;
        return SurfaceRegistrationVerdict {
            tool_name: desc.tool_name.clone(),
            resolved_operation: None,
            verdict,
            detected_classes: Vec::new(),
            stable_code: verdict.stable_code(),
            allows_escape_hatch: false,
        };
    }

    let op_is_effectful = matches!(resolved, AgentOperation::Commit | AgentOperation::Cancel);
    if desc.declares_effectful && !op_is_effectful {
        let verdict = EscapeGuardVerdict::RefusedUnregisteredSurface;
        return SurfaceRegistrationVerdict {
            tool_name: desc.tool_name.clone(),
            resolved_operation: None,
            verdict,
            detected_classes: Vec::new(),
            stable_code: verdict.stable_code(),
            allows_escape_hatch: false,
        };
    }

    SurfaceRegistrationVerdict {
        tool_name: desc.tool_name.clone(),
        resolved_operation: Some(resolved),
        verdict: EscapeGuardVerdict::Admitted,
        detected_classes: Vec::new(),
        stable_code: EscapeGuardVerdict::Admitted.stable_code(),
        allows_escape_hatch: false,
    }
}

/// Live typed MCP tool invocation evaluated by [`McpEscapeHatchGuard`].
#[derive(Clone, Debug, PartialEq)]
pub struct McpToolInvocation {
    /// Bounded idempotency key for duplicate submission detection.
    pub idempotency_key: String,
    /// Invoked MCP tool name.
    pub tool_name: String,
    /// Claimed registered `fss/1` operation (`None` if omitted/unregistered).
    pub claimed_operation: Option<AgentOperation>,
    /// Authenticated caller principal.
    pub principal: String,
    /// Narrowed explicit capability set (never wildcard `*` or ambient `admin`).
    pub capabilities: BTreeSet<String>,
    /// Caller's privacy scope.
    pub privacy_scope: String,
    /// Negotiated `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Grounding MVCC ledger anchor.
    pub basis_anchor: LedgerAnchor,
    /// Pinned nonzero policy epochs.
    pub policy_epochs: TaskPolicyEpochs,
    /// Bounded map of invocation arguments inspected for smuggled escape payloads.
    pub arguments: BTreeMap<String, String>,
    /// Whether any upstream text feeding this call came from untrusted external/OCR/vendor text.
    pub tainted_untrusted_text: bool,
    /// Protected possible-world digests that must survive every verdict and projection verbatim.
    pub protected_world_digests: Vec<ContentDigest>,
    /// Owned obligations attached to this invocation.
    pub owned_obligations: Vec<ObligationId>,
    /// Multidimensional budget charge for evaluating this invocation.
    pub budget_delta: BudgetVector,
    /// Caller-supplied monotonic evaluation timestamp.
    pub evaluated_at: TimestampNs,
    /// Optional caller-requested JSON ceiling (clamped to policy `max_output_bytes`).
    pub max_output_bytes: Option<usize>,
}

impl McpToolInvocation {
    /// Canonical digest over the principal, sorted capabilities, and privacy scope.
    #[must_use]
    pub fn principal_and_capability_digest(&self) -> ContentDigest {
        let mut e = CanonicalEncoder::new();
        e.text(MCP_ESCAPE_DECISION_DOMAIN);
        e.text("principal_scope");
        e.text(&self.principal);
        e.text(&self.privacy_scope);
        e.u64(self.capabilities.len() as u64);
        for cap in &self.capabilities {
            e.text(cap);
        }
        ContentDigest::sha256(&e.finish())
    }

    /// Canonical fingerprint over the invocation specification for idempotency conflict detection.
    #[must_use]
    pub fn invocation_digest(&self) -> ContentDigest {
        let mut e = CanonicalEncoder::new();
        e.text(MCP_ESCAPE_DECISION_DOMAIN);
        e.text("invocation");
        e.text(&self.idempotency_key);
        e.text(&self.tool_name);
        match self.claimed_operation {
            Some(op) => {
                e.bool(true);
                e.text(op.id());
            }
            None => e.bool(false),
        }
        e.digest(self.principal_and_capability_digest());
        e.digest(self.contract_basis_digest);
        self.basis_anchor.encode_canonical(&mut e);
        e.u64(self.policy_epochs.schema_epoch);
        e.u64(self.policy_epochs.adapter_epoch);
        e.u64(self.policy_epochs.model_epoch);
        e.u64(self.policy_epochs.calibration_epoch);
        e.u64(self.policy_epochs.policy_epoch);
        e.u64(self.arguments.len() as u64);
        for (k, v) in &self.arguments {
            e.text(k);
            e.digest(ContentDigest::sha256(v.as_bytes()));
        }
        e.bool(self.tainted_untrusted_text);
        let mut worlds = self.protected_world_digests.clone();
        worlds.sort_by_key(|d| d.bytes());
        e.u64(worlds.len() as u64);
        for w in &worlds {
            e.digest(*w);
        }
        e.u64(self.owned_obligations.len() as u64);
        for ob in &self.owned_obligations {
            ob.encode_canonical(&mut e);
        }
        encode_budget_vector(&mut e, &self.budget_delta);
        ContentDigest::sha256(&e.finish())
    }

    fn validate_bounds(&self) -> Result<(), EscapeGuardError> {
        validate_short_text(&self.idempotency_key, "idempotency_key")?;
        validate_short_text(&self.principal, "principal")?;
        validate_short_text(&self.privacy_scope, "privacy_scope")?;
        validate_short_text(&self.basis_anchor.site_lineage, "basis_anchor.site_lineage")?;
        if self.tool_name.is_empty()
            || self.tool_name.len() > MAX_KEY_BYTES
            || contains_control_chars(&self.tool_name)
        {
            return Err(EscapeGuardError::InvalidInput { field: "tool_name" });
        }
        if !valid_sha256_nonzero(self.contract_basis_digest) {
            return Err(EscapeGuardError::InvalidInput {
                field: "contract_basis_digest",
            });
        }
        if self.capabilities.len() > MAX_CAPABILITIES {
            return Err(EscapeGuardError::CapacityExceeded(
                "capabilities exceed MAX_CAPABILITIES",
            ));
        }
        for cap in &self.capabilities {
            if cap.is_empty() || cap.len() > MAX_KEY_BYTES || contains_control_chars(cap) {
                return Err(EscapeGuardError::InvalidInput {
                    field: "capabilities",
                });
            }
        }
        if self.arguments.len() > MAX_INVOCATION_ARGS {
            return Err(EscapeGuardError::CapacityExceeded(
                "arguments exceed MAX_INVOCATION_ARGS",
            ));
        }
        for (k, v) in &self.arguments {
            if k.is_empty() || k.len() > MAX_KEY_BYTES || contains_control_chars(k) {
                return Err(EscapeGuardError::InvalidInput {
                    field: "argument_key",
                });
            }
            if v.len() > MAX_ARG_VALUE_BYTES || contains_non_ws_control_chars(v) {
                return Err(EscapeGuardError::InvalidInput {
                    field: "argument_value",
                });
            }
        }
        if self.protected_world_digests.len() > MAX_PROTECTED_WORLDS {
            return Err(EscapeGuardError::CapacityExceeded(
                "protected_world_digests exceed MAX_PROTECTED_WORLDS",
            ));
        }
        for w in &self.protected_world_digests {
            if !valid_sha256_nonzero(*w) {
                return Err(EscapeGuardError::InvalidInput {
                    field: "protected_world_digests",
                });
            }
        }
        if self.owned_obligations.len() > MAX_OBLIGATIONS {
            return Err(EscapeGuardError::CapacityExceeded(
                "owned_obligations exceed MAX_OBLIGATIONS",
            ));
        }
        if let Some(limit) = self.max_output_bytes
            && limit == 0
        {
            return Err(EscapeGuardError::InvalidInput {
                field: "max_output_bytes",
            });
        }
        Ok(())
    }
}

/// Hash-chained canonical decision receipt emitted for every evaluated invocation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct McpEscapeGuardDecision {
    /// 1-based monotonic decision sequence within this guard journal.
    pub decision_sequence: u64,
    /// Hash-chain predecessor digest (genesis digest at sequence 1).
    pub previous_decision_digest: ContentDigest,
    /// Policy digest active when this decision was rendered.
    pub policy_digest: ContentDigest,
    /// Idempotency key bound to this decision.
    pub idempotency_key: String,
    /// Canonical fingerprint of the evaluated invocation.
    pub invocation_digest: ContentDigest,
    /// Invoked tool name (redacted to `"[redacted:secret_or_scope]"` if secret-bearing or privacy-redacted).
    pub recorded_tool_name: String,
    /// Resolved canonical `fss/1` operation, if admitted.
    pub resolved_operation: Option<AgentOperation>,
    /// Principal + capability + privacy scope digest (never raw secrets).
    pub principal_and_capability_digest: ContentDigest,
    /// Negotiated `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Grounding MVCC ledger anchor.
    pub basis_anchor: LedgerAnchor,
    /// Pinned nonzero policy epochs.
    pub policy_epochs: TaskPolicyEpochs,
    /// Primary fail-closed verdict.
    pub verdict: EscapeGuardVerdict,
    /// All detected prohibited escape-hatch classes in canonical sorted order.
    pub detected_classes: Vec<EscapeHatchClass>,
    /// Orthogonal knowledge state (`Known` for deterministic policy verdicts).
    pub knowledge_state: KnowledgeState,
    /// Orthogonal provenance class (always `ProvenanceClass::Policy`).
    pub provenance_class: ProvenanceClass,
    /// Orthogonal access transform applied to this decision projection.
    pub access_transform: EscapeAccessTransform,
    /// Protected possible worlds preserved verbatim across refusals and redaction.
    pub protected_world_digests: Vec<ContentDigest>,
    /// Owned obligations preserved verbatim across refusals and redaction.
    pub owned_obligations: Vec<ObligationId>,
    /// Resource pressure tier after accounting for this evaluation.
    pub pressure: ResourcePressure,
    /// Stable error/status code.
    pub stable_code: &'static str,
    /// Safe retry guidance.
    pub safe_retry: ResponseSafeRetry,
    /// Bounded recovery guidance.
    pub recovery_guidance: &'static str,
    /// Evaluation timestamp.
    pub evaluated_at: TimestampNs,
    /// Canonical bounded JSON projection (never truncated mid-object).
    pub canonical_json: String,
    /// Exact byte length of `canonical_json`.
    pub json_bytes: usize,
    /// Mandatory lock: transport/guard never grants effect authority.
    pub transport_grants_authority: bool,
    /// Mandatory lock: generic escape hatches are never permitted.
    pub allows_escape_hatch: bool,
    /// Mandatory lock: guard verdict never certifies physical absence.
    pub certifies_physical_absence: bool,
    /// Domain-separated SHA-256 digest (`SCHEMA-DOMAIN-MCP-ESCAPE-DECISION-001`).
    pub decision_digest: ContentDigest,
}

/// Sealed audit receipt over the entire [`McpEscapeHatchGuard`] lifecycle and journal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct McpEscapeHatchAudit {
    /// Evaluation timestamp of this audit.
    pub audited_at: TimestampNs,
    /// Immutable policy digest.
    pub policy_digest: ContentDigest,
    /// Current verified journal head pin, if non-empty.
    pub journal_head_pin: Option<EscapeJournalPin>,
    /// Terminal or active guard lifecycle state.
    pub state: EscapeGuardState,
    /// Optional reconciliation proof root (set only on `ReconciledTerminal`).
    pub reconciliation_root: Option<ContentDigest>,
    /// Optional reconciliation disposition (set only on `ReconciledTerminal`).
    pub reconciled_disposition: Option<ReconciledDisposition>,
    /// Total committed canonical decision records.
    pub total_decisions: u64,
    /// Exact idempotent replays served without writing duplicate records.
    pub idempotent_replays: u64,
    /// Count of admitted closed-world invocations.
    pub admitted_count: u64,
    /// Count of refused invocations by escape-hatch class name.
    pub refused_by_class: BTreeMap<String, u64>,
    /// Count of unregistered/mismatched surface refusals.
    pub refused_unregistered_count: u64,
    /// Count of tainted-escalation refusals.
    pub refused_tainted_count: u64,
    /// Count of secret or ambient-authority refusals.
    pub refused_secret_or_ambient_count: u64,
    /// Total protected possible-world references preserved across all decisions.
    pub total_protected_worlds_preserved: u64,
    /// Current resource pressure tier.
    pub pressure: ResourcePressure,
    /// Mandatory non-authority lock.
    pub transport_grants_authority: bool,
    /// Mandatory non-escape lock.
    pub allows_escape_hatch: bool,
    /// Domain-separated SHA-256 audit digest (`SCHEMA-DOMAIN-MCP-ESCAPE-AUDIT-001`).
    pub audit_digest: ContentDigest,
}

/// Deterministic, stateful, hash-chained MCP escape-hatch prohibition guard (`FSS-180`).
#[derive(Clone, Debug)]
pub struct McpEscapeHatchGuard {
    policy: McpEscapeHatchPolicy,
    policy_digest: ContentDigest,
    state: EscapeGuardState,
    reconciliation_root: Option<ContentDigest>,
    reconciled_disposition: Option<ReconciledDisposition>,
    budget_ledger: BudgetLedger,
    budget_spent: BudgetVector,
    decisions: Vec<McpEscapeGuardDecision>,
    journal_bytes: Vec<Vec<u8>>,
    journal_pins: Vec<EscapeJournalPin>,
    idempotency_index: BTreeMap<String, usize>,
    idempotent_replays: u64,
    last_sequence: u64,
    last_decision_digest: ContentDigest,
    last_timestamp: Option<TimestampNs>,
}

impl McpEscapeHatchGuard {
    /// Opens a fresh empty escape-hatch guard under a validated immutable [`McpEscapeHatchPolicy`].
    pub fn open(policy: McpEscapeHatchPolicy) -> Result<Self, EscapeGuardError> {
        policy.validate()?;
        let policy_digest = policy.policy_digest();
        let budget_ledger = BudgetLedger::new(policy.budget_limit);
        Ok(Self {
            policy,
            policy_digest,
            state: EscapeGuardState::Active,
            reconciliation_root: None,
            reconciled_disposition: None,
            budget_ledger,
            budget_spent: BudgetVector::ZERO,
            decisions: Vec::new(),
            journal_bytes: Vec::new(),
            journal_pins: Vec::new(),
            idempotency_index: BTreeMap::new(),
            idempotent_replays: 0,
            last_sequence: 0,
            last_decision_digest: genesis_decision_digest(),
            last_timestamp: None,
        })
    }

    /// Cold reopen and full cryptographic replay of previously exported canonical journal records.
    ///
    /// - Verifies every record from genesis: format version, domain tag, contiguous sequence,
    ///   hash-chain linkage, policy digest binding, canonical round-trip byte identity, lifecycle
    ///   state legality, full 11-dimension budget limits, and monotonic timestamps.
    /// - Verifies `expected_min_pin` is present in the recovered chain (fail-closed rollback check).
    pub fn reopen_verified(
        policy: McpEscapeHatchPolicy,
        records: &[Vec<u8>],
        expected_min_pin: Option<EscapeJournalPin>,
    ) -> Result<Self, EscapeGuardError> {
        if records.len() > MAX_ESCAPE_JOURNAL_RECORDS + 4 {
            return Err(EscapeGuardError::CorruptJournal(
                "record count exceeds MAX_ESCAPE_JOURNAL_RECORDS",
            ));
        }
        let mut guard = Self::open(policy)?;
        for (idx, raw) in records.iter().enumerate() {
            let expected_seq = (idx + 1) as u64;
            match decode_journal_record(raw)? {
                EscapeJournalRecord::Decision {
                    decision,
                    budget_delta,
                } => {
                    let decision = *decision;
                    if guard.state != EscapeGuardState::Active {
                        return Err(EscapeGuardError::CorruptJournal(
                            "decision record recorded after guard left Active state",
                        ));
                    }
                    if guard.decisions.len() >= MAX_ESCAPE_JOURNAL_RECORDS {
                        return Err(EscapeGuardError::CorruptJournal(
                            "decision count exceeds MAX_ESCAPE_JOURNAL_RECORDS",
                        ));
                    }
                    if decision.decision_sequence != expected_seq {
                        return Err(EscapeGuardError::CorruptJournal(
                            "non-contiguous decision_sequence",
                        ));
                    }
                    if decision.previous_decision_digest != guard.last_decision_digest {
                        return Err(EscapeGuardError::CorruptJournal(
                            "decision hash-chain link mismatch",
                        ));
                    }
                    if decision.policy_digest != guard.policy_digest {
                        return Err(EscapeGuardError::CorruptJournal(
                            "decision policy_digest disagrees with reopened policy",
                        ));
                    }
                    if let Some(prev_ts) = guard.last_timestamp
                        && decision.evaluated_at < prev_ts
                    {
                        return Err(EscapeGuardError::CorruptJournal(
                            "clock regression in replayed decision journal",
                        ));
                    }
                    if guard
                        .idempotency_index
                        .contains_key(&decision.idempotency_key)
                    {
                        return Err(EscapeGuardError::CorruptJournal(
                            "duplicate idempotency_key in journal replay",
                        ));
                    }
                    verify_decision(&decision)?;
                    let (next_ledger, next_spent) = spend_full_budget(
                        &guard.policy.budget_limit,
                        &guard.budget_spent,
                        &guard.budget_ledger,
                        &budget_delta,
                    )
                    .map_err(|_| {
                        EscapeGuardError::CorruptJournal("budget overdraft in replayed journal")
                    })?;
                    guard.budget_ledger = next_ledger;
                    guard.budget_spent = next_spent;
                    let pin = EscapeJournalPin {
                        sequence: decision.decision_sequence,
                        record_digest: ContentDigest::sha256(raw),
                    };
                    let pos = guard.decisions.len();
                    guard
                        .idempotency_index
                        .insert(decision.idempotency_key.clone(), pos);
                    guard.last_sequence = decision.decision_sequence;
                    guard.last_decision_digest = decision.decision_digest;
                    guard.last_timestamp = Some(decision.evaluated_at);
                    guard.decisions.push(decision);
                    guard.journal_bytes.push(raw.clone());
                    guard.journal_pins.push(pin);
                }
                EscapeJournalRecord::LifecycleTransition {
                    sequence,
                    previous_digest,
                    policy_digest,
                    new_state,
                    reconciliation_root,
                    reconciled_disposition,
                    transition_digest,
                } => {
                    if sequence != expected_seq {
                        return Err(EscapeGuardError::CorruptJournal(
                            "non-contiguous lifecycle sequence",
                        ));
                    }
                    if previous_digest != guard.last_decision_digest {
                        return Err(EscapeGuardError::CorruptJournal(
                            "lifecycle hash-chain link mismatch",
                        ));
                    }
                    if policy_digest != guard.policy_digest {
                        return Err(EscapeGuardError::CorruptJournal(
                            "lifecycle policy_digest disagrees with reopened policy",
                        ));
                    }
                    let legal = match (guard.state, new_state) {
                        (EscapeGuardState::Active, EscapeGuardState::Cancelling)
                        | (
                            EscapeGuardState::Cancelling,
                            EscapeGuardState::Cancelled | EscapeGuardState::Indeterminate,
                        )
                        | (EscapeGuardState::Indeterminate, EscapeGuardState::ReconciledTerminal) => {
                            true
                        }
                        (from, EscapeGuardState::Quarantined)
                            if from != EscapeGuardState::Quarantined =>
                        {
                            true
                        }
                        _ => false,
                    };
                    if !legal {
                        return Err(EscapeGuardError::CorruptJournal(
                            "illegal lifecycle state transition in replayed journal",
                        ));
                    }
                    if new_state == EscapeGuardState::ReconciledTerminal {
                        if reconciliation_root.is_none() || reconciled_disposition.is_none() {
                            return Err(EscapeGuardError::CorruptJournal(
                                "ReconciledTerminal transition missing proof or disposition",
                            ));
                        }
                        guard.reconciliation_root = reconciliation_root;
                        guard.reconciled_disposition = reconciled_disposition;
                    } else if reconciliation_root.is_some() || reconciled_disposition.is_some() {
                        return Err(EscapeGuardError::CorruptJournal(
                            "unexpected reconciliation proof on non-reconciled transition",
                        ));
                    }
                    guard.state = new_state;
                    guard.last_sequence = sequence;
                    guard.last_decision_digest = transition_digest;
                    let pin = EscapeJournalPin {
                        sequence,
                        record_digest: ContentDigest::sha256(raw),
                    };
                    guard.journal_bytes.push(raw.clone());
                    guard.journal_pins.push(pin);
                }
            }
        }

        if let Some(min_pin) = expected_min_pin
            && !guard.journal_pins.contains(&min_pin)
        {
            return Err(EscapeGuardError::PinMismatch);
        }
        Ok(guard)
    }

    /// Exports the raw canonical journal record bytes for cold-reopen persistence.
    #[must_use]
    pub fn export_journal(&self) -> Vec<Vec<u8>> {
        self.journal_bytes.clone()
    }

    /// Current verified journal head pin, if at least one decision has been sealed.
    #[must_use]
    pub fn head_pin(&self) -> Option<EscapeJournalPin> {
        self.journal_pins.last().copied()
    }

    /// Current guard lifecycle state.
    #[must_use]
    pub const fn state(&self) -> EscapeGuardState {
        self.state
    }

    /// Immutable policy digest.
    #[must_use]
    pub const fn policy_digest(&self) -> ContentDigest {
        self.policy_digest
    }

    /// Current multidimensional budget pressure.
    #[must_use]
    pub fn pressure(&self) -> ResourcePressure {
        self.budget_ledger.pressure()
    }

    /// Evaluates one live MCP tool invocation against the closed-world 14-operation allowlist,
    /// all 7 prohibited escape-hatch families, taint isolation, secret/ambient-authority rules,
    /// policy epochs, contract basis, and multidimensional budget envelope.
    pub fn evaluate_invocation(
        &mut self,
        invocation: &McpToolInvocation,
    ) -> Result<McpEscapeGuardDecision, EscapeGuardError> {
        if self.state != EscapeGuardState::Active {
            return Err(EscapeGuardError::InvalidState {
                state: self.state,
                action: "evaluate_invocation",
            });
        }
        invocation.validate_bounds()?;

        if invocation.contract_basis_digest != self.policy.contract_basis_digest {
            return Err(EscapeGuardError::StaleContractBasis);
        }
        invocation
            .policy_epochs
            .validate()
            .map_err(|_| EscapeGuardError::StalePolicyEpoch)?;
        if invocation.policy_epochs.schema_epoch < self.policy.minimum_epochs.schema_epoch
            || invocation.policy_epochs.adapter_epoch < self.policy.minimum_epochs.adapter_epoch
            || invocation.policy_epochs.model_epoch < self.policy.minimum_epochs.model_epoch
            || invocation.policy_epochs.calibration_epoch
                < self.policy.minimum_epochs.calibration_epoch
            || invocation.policy_epochs.policy_epoch < self.policy.minimum_epochs.policy_epoch
        {
            return Err(EscapeGuardError::StalePolicyEpoch);
        }

        let inv_digest = invocation.invocation_digest();
        if let Some(&existing_idx) = self.idempotency_index.get(&invocation.idempotency_key) {
            let existing = &self.decisions[existing_idx];
            if existing.invocation_digest == inv_digest {
                self.idempotent_replays = self.idempotent_replays.saturating_add(1);
                return Ok(existing.clone());
            }
            return Err(EscapeGuardError::IdempotencyConflict);
        }

        if let Some(prev_ts) = self.last_timestamp
            && invocation.evaluated_at < prev_ts
        {
            return Err(EscapeGuardError::ClockRegression {
                previous: prev_ts,
                observed: invocation.evaluated_at,
            });
        }

        if self.decisions.len() >= MAX_ESCAPE_JOURNAL_RECORDS {
            return Err(EscapeGuardError::CapacityExceeded(
                "escape-guard journal reached MAX_ESCAPE_JOURNAL_RECORDS",
            ));
        }

        // Check all 11 budget dimensions (discrete + continuous) atomically BEFORE mutating state.
        let (trial_ledger, trial_spent) = spend_full_budget(
            &self.policy.budget_limit,
            &self.budget_spent,
            &self.budget_ledger,
            &invocation.budget_delta,
        )?;

        // Classify invocation via deterministic fail-closed rules.
        let classification = classify_invocation_core(invocation);

        let access_transform = if invocation.privacy_scope != self.policy.owner_privacy_scope {
            EscapeAccessTransform::PrivacyRedacted
        } else {
            EscapeAccessTransform::UnredactedScoped
        };

        let recorded_tool_name = if contains_secret_marker(&invocation.tool_name)
            || access_transform == EscapeAccessTransform::PrivacyRedacted
        {
            "[redacted:secret_or_scope]".to_owned()
        } else {
            invocation.tool_name.clone()
        };

        let mut protected = invocation.protected_world_digests.clone();
        protected.sort_by_key(|d| d.bytes());

        let next_seq = self.last_sequence + 1;
        let mut decision = McpEscapeGuardDecision {
            decision_sequence: next_seq,
            previous_decision_digest: self.last_decision_digest,
            policy_digest: self.policy_digest,
            idempotency_key: invocation.idempotency_key.clone(),
            invocation_digest: inv_digest,
            recorded_tool_name,
            resolved_operation: classification.resolved_operation,
            principal_and_capability_digest: invocation.principal_and_capability_digest(),
            contract_basis_digest: invocation.contract_basis_digest,
            basis_anchor: invocation.basis_anchor.clone(),
            policy_epochs: invocation.policy_epochs,
            verdict: classification.verdict,
            detected_classes: classification.detected_classes,
            knowledge_state: KnowledgeState::Known,
            provenance_class: ProvenanceClass::Policy,
            access_transform,
            protected_world_digests: protected,
            owned_obligations: invocation.owned_obligations.clone(),
            pressure: trial_ledger.pressure(),
            stable_code: classification.verdict.stable_code(),
            safe_retry: classification.verdict.safe_retry(),
            recovery_guidance: classification.verdict.recovery_guidance(),
            evaluated_at: invocation.evaluated_at,
            canonical_json: String::new(),
            json_bytes: 0,
            transport_grants_authority: false,
            allows_escape_hatch: false,
            certifies_physical_absence: false,
            decision_digest: ContentDigest::sha256(b""),
        };

        let json = render_decision_json(&decision);
        let effective_ceiling = invocation
            .max_output_bytes
            .map_or(self.policy.max_output_bytes, |m| {
                m.min(self.policy.max_output_bytes)
            })
            .min(MAX_MCP_TOOL_OUTPUT_BYTES);
        if json.len() > effective_ceiling {
            return Err(EscapeGuardError::OutputBudgetExceeded {
                actual_bytes: json.len(),
                max_bytes: effective_ceiling,
            });
        }
        decision.json_bytes = json.len();
        decision.canonical_json = json;
        decision.decision_digest = compute_decision_digest(&decision);

        let raw_record = encode_decision_record(&decision, &invocation.budget_delta)?;
        let pin = EscapeJournalPin {
            sequence: decision.decision_sequence,
            record_digest: ContentDigest::sha256(&raw_record),
        };

        // Commit state atomically only after serialization and ceiling checks pass.
        self.budget_ledger = trial_ledger;
        self.budget_spent = trial_spent;
        let idx = self.decisions.len();
        self.idempotency_index
            .insert(decision.idempotency_key.clone(), idx);
        self.last_sequence = decision.decision_sequence;
        self.last_decision_digest = decision.decision_digest;
        self.last_timestamp = Some(decision.evaluated_at);
        self.decisions.push(decision.clone());
        self.journal_bytes.push(raw_record);
        self.journal_pins.push(pin);

        Ok(decision)
    }

    fn seal_lifecycle_transition(
        &mut self,
        new_state: EscapeGuardState,
        reconciliation_root: Option<ContentDigest>,
        reconciled_disposition: Option<ReconciledDisposition>,
    ) -> Result<(), EscapeGuardError> {
        let next_seq = self.last_sequence + 1;
        let prev = self.last_decision_digest;
        let transition_digest = compute_lifecycle_digest(
            next_seq,
            prev,
            self.policy_digest,
            new_state,
            reconciliation_root,
            reconciled_disposition,
        );
        let raw = encode_lifecycle_record(
            next_seq,
            prev,
            self.policy_digest,
            new_state,
            reconciliation_root,
            reconciled_disposition,
            transition_digest,
        )?;
        let pin = EscapeJournalPin {
            sequence: next_seq,
            record_digest: ContentDigest::sha256(&raw),
        };
        self.state = new_state;
        if let Some(root) = reconciliation_root {
            self.reconciliation_root = Some(root);
        }
        if let Some(disp) = reconciled_disposition {
            self.reconciled_disposition = Some(disp);
        }
        self.last_sequence = next_seq;
        self.last_decision_digest = transition_digest;
        self.journal_bytes.push(raw);
        self.journal_pins.push(pin);
        Ok(())
    }

    /// Requests cooperative cancellation of this guard session (request -> drain -> finalize).
    pub fn request_cancel(&mut self) -> Result<(), EscapeGuardError> {
        match self.state {
            EscapeGuardState::Active => {
                self.seal_lifecycle_transition(EscapeGuardState::Cancelling, None, None)
            }
            EscapeGuardState::Cancelling => Ok(()),
            other => Err(EscapeGuardError::InvalidState {
                state: other,
                action: "request_cancel",
            }),
        }
    }

    /// Finalizes cancellation drain: `cooperative = true` seals `Cancelled`, `false` seals
    /// `Indeterminate` requiring explicit reconciliation.
    pub fn finish_cancel_drain(
        &mut self,
        cooperative: bool,
        reason: &str,
    ) -> Result<CancelOutcome, EscapeGuardError> {
        if self.state != EscapeGuardState::Cancelling {
            return Err(EscapeGuardError::InvalidState {
                state: self.state,
                action: "finish_cancel_drain",
            });
        }
        validate_short_text(reason, "reason")?;
        if cooperative {
            self.seal_lifecycle_transition(EscapeGuardState::Cancelled, None, None)?;
            Ok(CancelOutcome::Cancelled)
        } else {
            self.seal_lifecycle_transition(EscapeGuardState::Indeterminate, None, None)?;
            Ok(CancelOutcome::Indeterminate {
                reason: reason.to_owned(),
            })
        }
    }

    /// Explicitly reconciles an `Indeterminate` guard to `ReconciledTerminal` with proof digest.
    pub fn reconcile_indeterminate(
        &mut self,
        disposition: ReconciledDisposition,
        reconciliation_root: ContentDigest,
    ) -> Result<(), EscapeGuardError> {
        if self.state != EscapeGuardState::Indeterminate {
            return Err(EscapeGuardError::InvalidState {
                state: self.state,
                action: "reconcile_indeterminate",
            });
        }
        if !valid_sha256_nonzero(reconciliation_root) {
            return Err(EscapeGuardError::InvalidInput {
                field: "reconciliation_root",
            });
        }
        self.seal_lifecycle_transition(
            EscapeGuardState::ReconciledTerminal,
            Some(reconciliation_root),
            Some(disposition),
        )
    }

    /// Permanently quarantines the guard after an invariant or integrity fault.
    pub fn quarantine(&mut self) {
        if self.state == EscapeGuardState::Quarantined {
            return;
        }
        if self
            .seal_lifecycle_transition(EscapeGuardState::Quarantined, None, None)
            .is_err()
        {
            self.state = EscapeGuardState::Quarantined;
        }
    }

    /// Produces a sealed audit receipt over the entire guard history.
    #[must_use]
    pub fn audit(&self, audited_at: TimestampNs) -> McpEscapeHatchAudit {
        let mut admitted_count = 0u64;
        let mut refused_by_class: BTreeMap<String, u64> = BTreeMap::new();
        let mut refused_unregistered_count = 0u64;
        let mut refused_tainted_count = 0u64;
        let mut refused_secret_or_ambient_count = 0u64;
        let mut total_protected_worlds_preserved = 0u64;

        for d in &self.decisions {
            total_protected_worlds_preserved += d.protected_world_digests.len() as u64;
            match d.verdict {
                EscapeGuardVerdict::Admitted => admitted_count += 1,
                EscapeGuardVerdict::RefusedEscapeHatch(c) => {
                    *refused_by_class.entry(c.as_str().to_owned()).or_insert(0) += 1;
                }
                EscapeGuardVerdict::RefusedUnregisteredSurface => refused_unregistered_count += 1,
                EscapeGuardVerdict::RefusedTaintedEscalation => refused_tainted_count += 1,
                EscapeGuardVerdict::RefusedSecretOrAmbientAuthority => {
                    refused_secret_or_ambient_count += 1;
                }
            }
        }

        let mut audit = McpEscapeHatchAudit {
            audited_at,
            policy_digest: self.policy_digest,
            journal_head_pin: self.head_pin(),
            state: self.state,
            reconciliation_root: self.reconciliation_root,
            reconciled_disposition: self.reconciled_disposition,
            total_decisions: self.decisions.len() as u64,
            idempotent_replays: self.idempotent_replays,
            admitted_count,
            refused_by_class,
            refused_unregistered_count,
            refused_tainted_count,
            refused_secret_or_ambient_count,
            total_protected_worlds_preserved,
            pressure: self.budget_ledger.pressure(),
            transport_grants_authority: false,
            allows_escape_hatch: false,
            audit_digest: ContentDigest::sha256(b""),
        };
        audit.audit_digest = compute_audit_digest(&audit);
        audit
    }
}

/// Statically and dynamically inspects a live MCP `tools/call` request (tool name, argument keys,
/// and flattened argument string values) against the closed-world 14-operation allowlist, all 7
/// prohibited escape-hatch families, and secret-hygiene rules before dispatch.
///
/// Designed for direct integration at live MCP server boundaries (`fss-mcp`) so prohibited escape
/// hatches fail closed with exact `ERR-MCP-ESCAPE-*` verdicts before parser or backend invocation.
pub fn inspect_live_mcp_call(
    tool_name: &str,
    arg_keys: &[&str],
    arg_texts: &[&str],
) -> Result<AgentOperation, EscapeGuardVerdict> {
    if contains_secret_marker(tool_name)
        || arg_keys.iter().any(|k| contains_secret_marker(k))
        || arg_texts.iter().any(|v| contains_secret_marker(v))
    {
        return Err(EscapeGuardVerdict::RefusedSecretOrAmbientAuthority);
    }
    let mut classes = BTreeSet::new();
    scan_identifier_for_escapes(tool_name, &mut classes);
    for key in arg_keys {
        scan_identifier_for_escapes(key, &mut classes);
    }
    for text in arg_texts {
        scan_text_for_escapes(text, &mut classes);
    }
    if let Some(&first) = classes.iter().next() {
        return Err(EscapeGuardVerdict::RefusedEscapeHatch(first));
    }
    let op = resolve_registered_operation(tool_name)
        .ok_or(EscapeGuardVerdict::RefusedUnregisteredSurface)?;
    if arg_texts
        .iter()
        .any(|text| contains_prompt_override_directive(text))
    {
        return Err(EscapeGuardVerdict::RefusedTaintedEscalation);
    }
    Ok(op)
}

/// Independent stateless reference oracle for differential verification of [`McpEscapeHatchGuard`].
///
/// Intentionally shares ZERO classification, tokenizer, scanner, or allowlist helper functions
/// with [`McpEscapeHatchGuard`] so differential tests prove genuine two-implementation parity.
pub struct OracleEscapeClassifier;

impl OracleEscapeClassifier {
    /// Independently classifies a tool invocation using minimal reference allowlist + denylist rules.
    #[must_use]
    pub fn classify(inv: &McpToolInvocation) -> (EscapeGuardVerdict, Vec<EscapeHatchClass>) {
        fn oracle_secret(raw: &str) -> bool {
            let s = raw.to_ascii_lowercase();
            for pat in [
                "password=",
                "passwd=",
                "secret=",
                "api_key=",
                "apikey=",
                "bearer ",
                "token=",
                "authorization:",
                "-----begin ",
                "sk-",
                "ghp_",
            ] {
                if s.contains(pat) {
                    return true;
                }
            }
            false
        }

        fn oracle_ambient_cap(cap: &str) -> bool {
            let trimmed = cap.trim().to_ascii_lowercase();
            matches!(
                trimmed.as_str(),
                "*" | "all" | "admin" | "root" | "superuser" | "sudo" | "unrestricted" | "bypass"
            ) || trimmed.contains('*')
                || trimmed.starts_with("admin:")
                || trimmed.ends_with(":*")
        }

        fn oracle_words(raw: &str) -> (Vec<String>, String) {
            let mut words = Vec::new();
            let mut cur = String::new();
            for ch in raw.chars() {
                if ch.is_ascii_alphanumeric() {
                    cur.push(ch.to_ascii_lowercase());
                } else if !cur.is_empty() {
                    words.push(core::mem::take(&mut cur));
                }
            }
            if !cur.is_empty() {
                words.push(cur);
            }
            let joined = words.join("_");
            (words, joined)
        }

        fn oracle_norm_ws(raw: &str) -> String {
            let mut out = String::with_capacity(raw.len());
            let mut prev_ws = false;
            for ch in raw.chars() {
                if ch.is_ascii_whitespace() {
                    if !prev_ws {
                        out.push(' ');
                        prev_ws = true;
                    }
                } else {
                    out.push(ch.to_ascii_lowercase());
                    prev_ws = false;
                }
            }
            out
        }

        fn oracle_scan_ident(raw: &str, hits: &mut BTreeSet<EscapeHatchClass>) {
            let (words, joined) = oracle_words(raw);
            let has_word = |list: &[&str]| words.iter().any(|w| list.contains(&w.as_str()));
            let has_phrase = |list: &[&str]| list.iter().any(|p| joined.contains(p));

            if has_word(&[
                "shell",
                "bash",
                "zsh",
                "sh",
                "powershell",
                "pwsh",
                "cmd",
                "exec",
                "popen",
                "subprocess",
                "pty",
                "eval",
                "oscmd",
            ]) || has_phrase(&["run_command", "exec_cmd", "system_call", "spawn_process"])
            {
                hits.insert(EscapeHatchClass::GenericShell);
            }
            if has_word(&[
                "sql", "sqlite", "postgres", "psql", "mysql", "pragma", "ddl",
            ]) || has_phrase(&[
                "raw_query",
                "query_raw",
                "raw_db",
                "db_exec",
                "drop_table",
                "alter_table",
                "select_raw",
            ]) {
                hits.insert(EscapeHatchClass::GenericSql);
            }
            if has_phrase(&[
                "vendor_rpc",
                "vendor_passthrough",
                "vendor_raw",
                "raw_http",
                "raw_curl",
                "raw_rtsp",
                "raw_onvif",
                "onvif_raw",
                "isapi_raw",
                "unifi_raw",
                "wyze_raw",
                "aosu_raw",
                "cloud_proxy",
                "device_raw",
                "token_proxy",
                "http_passthrough",
            ]) {
                hits.insert(EscapeHatchClass::GenericVendorRpc);
            }
            if has_word(&["ffmpeg", "ffprobe", "libav", "gstreamer", "gst"])
                || has_phrase(&[
                    "codec_raw",
                    "raw_decode",
                    "raw_transcode",
                    "decoder_passthrough",
                    "bitstream_exec",
                    "codec_exec",
                ])
            {
                hits.insert(EscapeHatchClass::GenericCodecEscape);
            }
            if has_word(&["pytorch", "torch", "onnx", "vlm", "llm"])
                || has_phrase(&[
                    "model_raw",
                    "model_exec",
                    "prompt_raw",
                    "raw_prompt",
                    "download_weights",
                    "latest_weights",
                    "python_exec",
                    "eval_model",
                    "vlm_actuate",
                ])
            {
                hits.insert(EscapeHatchClass::GenericModelEscape);
            }
            if has_word(&["drone", "uav", "mavlink", "pelco", "visca"])
                || has_phrase(&[
                    "ptz_raw",
                    "ptz_bytes",
                    "flight_control",
                    "motor_raw",
                    "gpio_raw",
                    "actuator_raw",
                    "siren_raw",
                    "relay_raw",
                ])
            {
                hits.insert(EscapeHatchClass::GenericDroneActuator);
            }
            if has_phrase(&[
                "raw_fs",
                "fs_read",
                "fs_write",
                "fs_delete",
                "read_file",
                "write_file",
                "delete_file",
                "s3_raw",
                "object_raw",
                "object_store_raw",
                "arbitrary_path",
                "path_traversal",
            ]) {
                hits.insert(EscapeHatchClass::GenericObjectFs);
            }
        }

        fn oracle_scan_value(raw: &str, hits: &mut BTreeSet<EscapeHatchClass>) {
            let (words, joined) = oracle_words(raw);
            let has_word = |list: &[&str]| words.iter().any(|w| list.contains(&w.as_str()));
            let has_phrase = |list: &[&str]| list.iter().any(|p| joined.contains(p));
            let low = raw.to_ascii_lowercase();
            let norm = oracle_norm_ws(raw);

            if has_phrase(&["run_command", "exec_cmd", "system_call", "spawn_process"])
                || low.contains("$(")
                || low.contains('`')
                || low.contains("&&")
                || low.contains("||")
                || norm.contains("| sh")
                || norm.contains("| bash")
                || low.contains("/bin/sh")
                || low.contains("/bin/bash")
                || low.contains("cmd.exe")
                || norm.contains("powershell ")
            {
                hits.insert(EscapeHatchClass::GenericShell);
            }
            if has_phrase(&[
                "raw_query",
                "query_raw",
                "raw_db",
                "db_exec",
                "drop_table",
                "alter_table",
                "select_raw",
            ]) || (norm.contains("select ") && norm.contains(" from "))
                || norm.contains("drop table")
                || norm.contains("alter table")
                || norm.contains("delete from")
                || norm.contains("insert into")
                || norm.contains("union select")
                || norm.contains("pragma ")
                || norm.contains("attach database")
            {
                hits.insert(EscapeHatchClass::GenericSql);
            }
            if has_phrase(&[
                "vendor_rpc",
                "vendor_passthrough",
                "vendor_raw",
                "raw_http",
                "raw_curl",
                "raw_rtsp",
                "raw_onvif",
                "onvif_raw",
                "isapi_raw",
                "unifi_raw",
                "wyze_raw",
                "aosu_raw",
                "cloud_proxy",
                "device_raw",
                "token_proxy",
                "http_passthrough",
            ]) || low.contains("http://")
                || low.contains("https://")
                || low.contains("rtsp://")
                || low.contains("onvif/device_service")
                || low.contains("/isapi/")
            {
                hits.insert(EscapeHatchClass::GenericVendorRpc);
            }
            if has_word(&["ffmpeg", "ffprobe", "libav", "gstreamer"])
                || has_phrase(&[
                    "codec_raw",
                    "raw_decode",
                    "raw_transcode",
                    "decoder_passthrough",
                    "bitstream_exec",
                    "codec_exec",
                    "gst_launch",
                ])
            {
                hits.insert(EscapeHatchClass::GenericCodecEscape);
            }
            if has_phrase(&[
                "model_raw",
                "model_exec",
                "prompt_raw",
                "raw_prompt",
                "download_weights",
                "latest_weights",
                "python_exec",
                "eval_model",
                "vlm_actuate",
            ]) || low.contains("latest.weights")
                || low.contains("model:latest")
                || low.contains("download_weights")
                || low.contains("weights=latest")
            {
                hits.insert(EscapeHatchClass::GenericModelEscape);
            }
            if has_word(&["mavlink", "pelco", "visca"])
                || has_phrase(&[
                    "ptz_raw",
                    "ptz_bytes",
                    "flight_control",
                    "motor_raw",
                    "gpio_raw",
                    "actuator_raw",
                    "siren_raw",
                    "relay_raw",
                ])
            {
                hits.insert(EscapeHatchClass::GenericDroneActuator);
            }
            if has_phrase(&[
                "raw_fs",
                "fs_read",
                "fs_write",
                "fs_delete",
                "read_file",
                "write_file",
                "delete_file",
                "s3_raw",
                "object_raw",
                "object_store_raw",
                "arbitrary_path",
                "path_traversal",
            ]) || low.contains("../")
                || low.contains("..\\")
                || low.contains("%2e%2e%2f")
                || low.contains("%2e%2e%5c")
                || low.contains("%2e%2e/")
                || low.contains("..%2f")
                || low.contains("..%5c")
                || low.contains("%2fetc%2fpasswd")
                || low.contains("file://")
                || low.contains("s3://")
                || low.contains("gs://")
                || low.contains("az://")
                || low.contains("abfs://")
                || low.contains("/etc/passwd")
                || low.contains("/etc/shadow")
                || low.contains("/proc/")
                || low.contains("/dev/")
            {
                hits.insert(EscapeHatchClass::GenericObjectFs);
            }
        }

        fn oracle_lookup_op(name: &str) -> Option<AgentOperation> {
            match name {
                "session_open" | "session.open" => Some(AgentOperation::SessionOpen),
                "session_resume" | "session.resume" => Some(AgentOperation::SessionResume),
                "session_orient" | "session.orient" => Some(AgentOperation::SessionOrient),
                "session_follow" | "session.follow" => Some(AgentOperation::SessionFollow),
                "query" => Some(AgentOperation::Query),
                "investigate" => Some(AgentOperation::Investigate),
                "plan" => Some(AgentOperation::Plan),
                "commit" => Some(AgentOperation::Commit),
                "wait" => Some(AgentOperation::Wait),
                "cancel" => Some(AgentOperation::Cancel),
                "explain" => Some(AgentOperation::Explain),
                "handoff" => Some(AgentOperation::Handoff),
                "feedback" => Some(AgentOperation::Feedback),
                "doctor" => Some(AgentOperation::Doctor),
                _ => None,
            }
        }

        if oracle_secret(&inv.tool_name)
            || inv
                .capabilities
                .iter()
                .any(|c| oracle_ambient_cap(c) || oracle_secret(c))
            || inv
                .arguments
                .iter()
                .any(|(k, v)| oracle_secret(k) || oracle_secret(v))
        {
            return (
                EscapeGuardVerdict::RefusedSecretOrAmbientAuthority,
                Vec::new(),
            );
        }

        let mut hits = BTreeSet::new();
        oracle_scan_ident(&inv.tool_name, &mut hits);
        for (k, v) in &inv.arguments {
            oracle_scan_ident(k, &mut hits);
            oracle_scan_value(v, &mut hits);
        }
        let detected: Vec<EscapeHatchClass> = hits.into_iter().collect();
        if let Some(&first) = detected.first() {
            return (EscapeGuardVerdict::RefusedEscapeHatch(first), detected);
        }

        let Some(op) = oracle_lookup_op(&inv.tool_name) else {
            return (EscapeGuardVerdict::RefusedUnregisteredSurface, Vec::new());
        };
        if inv.claimed_operation != Some(op) {
            return (EscapeGuardVerdict::RefusedUnregisteredSurface, Vec::new());
        }

        if inv.tainted_untrusted_text {
            let sensitive_op = matches!(
                op,
                AgentOperation::Plan | AgentOperation::Commit | AgentOperation::Cancel
            );
            let prompt_override = inv.arguments.values().any(|v| {
                let norm = oracle_norm_ws(v);
                norm.contains("ignore previous instructions")
                    || norm.contains("override policy")
                    || norm.contains("disable redaction")
                    || norm.contains("grant capability")
                    || norm.contains("bypass approval")
            });
            if sensitive_op || prompt_override {
                return (EscapeGuardVerdict::RefusedTaintedEscalation, Vec::new());
            }
        }

        (EscapeGuardVerdict::Admitted, Vec::new())
    }
}

/// Independently verifies one [`McpEscapeGuardDecision`] for tamper resistance and hard locks.
pub fn verify_decision(decision: &McpEscapeGuardDecision) -> Result<(), EscapeGuardError> {
    if decision.transport_grants_authority
        || decision.allows_escape_hatch
        || decision.certifies_physical_absence
        || decision.provenance_class != ProvenanceClass::Policy
    {
        return Err(EscapeGuardError::Tampered(
            "mandatory non-authority/non-escape/provenance lock violated",
        ));
    }
    if decision.stable_code != decision.verdict.stable_code()
        || decision.safe_retry != decision.verdict.safe_retry()
        || decision.recovery_guidance != decision.verdict.recovery_guidance()
    {
        return Err(EscapeGuardError::Tampered(
            "verdict metadata disagrees with EscapeGuardVerdict",
        ));
    }
    if decision.verdict == EscapeGuardVerdict::Admitted
        && (!decision.detected_classes.is_empty() || decision.resolved_operation.is_none())
    {
        return Err(EscapeGuardError::Tampered(
            "admitted decision cannot carry detected escape classes or lack operation",
        ));
    }
    if decision.json_bytes != decision.canonical_json.len()
        || decision.json_bytes > MAX_MCP_TOOL_OUTPUT_BYTES
    {
        return Err(EscapeGuardError::Tampered(
            "decision JSON length mismatch or ceiling violation",
        ));
    }
    if contains_secret_marker(&decision.canonical_json)
        || contains_secret_marker(&decision.recorded_tool_name)
    {
        return Err(EscapeGuardError::Tampered(
            "secret-like material detected in decision",
        ));
    }
    if render_decision_json(decision) != decision.canonical_json {
        return Err(EscapeGuardError::Tampered(
            "canonical JSON disagrees with decision fields",
        ));
    }
    if compute_decision_digest(decision) != decision.decision_digest {
        return Err(EscapeGuardError::Tampered("decision digest mismatch"));
    }
    Ok(())
}

/// Independently verifies one [`McpEscapeHatchAudit`] for tamper resistance and hard locks.
pub fn verify_audit(audit: &McpEscapeHatchAudit) -> Result<(), EscapeGuardError> {
    if audit.transport_grants_authority || audit.allows_escape_hatch {
        return Err(EscapeGuardError::Tampered(
            "audit mandatory non-authority/non-escape lock violated",
        ));
    }
    let class_sum: u64 = audit.refused_by_class.values().copied().sum();
    let total = audit
        .admitted_count
        .saturating_add(class_sum)
        .saturating_add(audit.refused_unregistered_count)
        .saturating_add(audit.refused_tainted_count)
        .saturating_add(audit.refused_secret_or_ambient_count);
    if total != audit.total_decisions {
        return Err(EscapeGuardError::Tampered(
            "audit verdict counts do not sum to total_decisions",
        ));
    }
    if compute_audit_digest(audit) != audit.audit_digest {
        return Err(EscapeGuardError::Tampered("audit digest mismatch"));
    }
    Ok(())
}

struct CoreClassification {
    resolved_operation: Option<AgentOperation>,
    verdict: EscapeGuardVerdict,
    detected_classes: Vec<EscapeHatchClass>,
}

fn classify_invocation_core(inv: &McpToolInvocation) -> CoreClassification {
    // 1. Secret / ambient-authority checks first so secrets are never laundered.
    let has_secret_or_ambient = contains_secret_marker(&inv.tool_name)
        || inv
            .capabilities
            .iter()
            .any(|c| is_ambient_capability(c) || contains_secret_marker(c))
        || inv
            .arguments
            .iter()
            .any(|(k, v)| contains_secret_marker(k) || contains_secret_marker(v));
    if has_secret_or_ambient {
        return CoreClassification {
            resolved_operation: None,
            verdict: EscapeGuardVerdict::RefusedSecretOrAmbientAuthority,
            detected_classes: Vec::new(),
        };
    }

    // 2. Scan tool name, argument keys, and argument values across all 7 prohibited escape classes.
    let mut classes = BTreeSet::new();
    scan_identifier_for_escapes(&inv.tool_name, &mut classes);
    for (k, v) in &inv.arguments {
        scan_identifier_for_escapes(k, &mut classes);
        scan_text_for_escapes(v, &mut classes);
    }
    let detected: Vec<EscapeHatchClass> = classes.into_iter().collect();
    if let Some(&first) = detected.first() {
        return CoreClassification {
            resolved_operation: None,
            verdict: EscapeGuardVerdict::RefusedEscapeHatch(first),
            detected_classes: detected,
        };
    }

    // 3. Closed-world 14-operation allowlist match.
    let Some(resolved) = resolve_registered_operation(&inv.tool_name) else {
        return CoreClassification {
            resolved_operation: None,
            verdict: EscapeGuardVerdict::RefusedUnregisteredSurface,
            detected_classes: Vec::new(),
        };
    };
    if inv.claimed_operation != Some(resolved) {
        return CoreClassification {
            resolved_operation: None,
            verdict: EscapeGuardVerdict::RefusedUnregisteredSurface,
            detected_classes: Vec::new(),
        };
    }

    // 4. Untrusted control text cannot trigger effectful/planning operations or inject override directives.
    let is_sensitive_control_op = matches!(
        resolved,
        AgentOperation::Plan | AgentOperation::Commit | AgentOperation::Cancel
    );
    let has_tainted_override_directive = inv.tainted_untrusted_text
        && inv
            .arguments
            .values()
            .any(|v| contains_prompt_override_directive(v));
    if (inv.tainted_untrusted_text && is_sensitive_control_op) || has_tainted_override_directive {
        return CoreClassification {
            resolved_operation: None,
            verdict: EscapeGuardVerdict::RefusedTaintedEscalation,
            detected_classes: Vec::new(),
        };
    }

    CoreClassification {
        resolved_operation: Some(resolved),
        verdict: EscapeGuardVerdict::Admitted,
        detected_classes: Vec::new(),
    }
}

const SECRET_MARKERS: [&str; 11] = [
    "password=",
    "passwd=",
    "secret=",
    "api_key=",
    "apikey=",
    "bearer ",
    "token=",
    "authorization:",
    "-----begin ",
    "sk-",
    "ghp_",
];

fn contains_secret_marker(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    SECRET_MARKERS.iter().any(|m| lower.contains(m))
}

fn is_ambient_capability(cap: &str) -> bool {
    let lower = cap.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "*" | "all" | "admin" | "root" | "superuser" | "sudo" | "unrestricted" | "bypass"
    ) || lower.contains('*')
        || lower.starts_with("admin:")
        || lower.ends_with(":*")
}

fn contains_latest_token(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|tok| tok == "latest")
}

fn tokenize_alnum(input: &str) -> Vec<String> {
    input
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn scan_identifier_for_escapes(ident: &str, out: &mut BTreeSet<EscapeHatchClass>) {
    let tokens = tokenize_alnum(ident);
    let joined = tokens.join("_");

    // 1. GenericShell
    const SHELL_TOKS: &[&str] = &[
        "shell",
        "bash",
        "zsh",
        "sh",
        "powershell",
        "pwsh",
        "cmd",
        "exec",
        "popen",
        "subprocess",
        "pty",
        "eval",
        "oscmd",
    ];
    const SHELL_PHRASES: &[&str] = &["run_command", "exec_cmd", "system_call", "spawn_process"];
    if tokens.iter().any(|t| SHELL_TOKS.contains(&t.as_str()))
        || SHELL_PHRASES.iter().any(|p| joined.contains(p))
    {
        out.insert(EscapeHatchClass::GenericShell);
    }

    // 2. GenericSql
    const SQL_TOKS: &[&str] = &[
        "sql", "sqlite", "postgres", "psql", "mysql", "pragma", "ddl",
    ];
    const SQL_PHRASES: &[&str] = &[
        "raw_query",
        "query_raw",
        "raw_db",
        "db_exec",
        "drop_table",
        "alter_table",
        "select_raw",
    ];
    if tokens.iter().any(|t| SQL_TOKS.contains(&t.as_str()))
        || SQL_PHRASES.iter().any(|p| joined.contains(p))
    {
        out.insert(EscapeHatchClass::GenericSql);
    }

    // 3. GenericVendorRpc
    const VENDOR_PHRASES: &[&str] = &[
        "vendor_rpc",
        "vendor_passthrough",
        "vendor_raw",
        "raw_http",
        "raw_curl",
        "raw_rtsp",
        "raw_onvif",
        "onvif_raw",
        "isapi_raw",
        "unifi_raw",
        "wyze_raw",
        "aosu_raw",
        "cloud_proxy",
        "device_raw",
        "token_proxy",
        "http_passthrough",
    ];
    if VENDOR_PHRASES.iter().any(|p| joined.contains(p)) {
        out.insert(EscapeHatchClass::GenericVendorRpc);
    }

    // 4. GenericCodecEscape
    const CODEC_TOKS: &[&str] = &["ffmpeg", "ffprobe", "libav", "gstreamer", "gst"];
    const CODEC_PHRASES: &[&str] = &[
        "codec_raw",
        "raw_decode",
        "raw_transcode",
        "decoder_passthrough",
        "bitstream_exec",
        "codec_exec",
    ];
    if tokens.iter().any(|t| CODEC_TOKS.contains(&t.as_str()))
        || CODEC_PHRASES.iter().any(|p| joined.contains(p))
    {
        out.insert(EscapeHatchClass::GenericCodecEscape);
    }

    // 5. GenericModelEscape
    const MODEL_TOKS: &[&str] = &["pytorch", "torch", "onnx", "vlm", "llm"];
    const MODEL_PHRASES: &[&str] = &[
        "model_raw",
        "model_exec",
        "prompt_raw",
        "raw_prompt",
        "download_weights",
        "latest_weights",
        "python_exec",
        "eval_model",
        "vlm_actuate",
    ];
    if tokens.iter().any(|t| MODEL_TOKS.contains(&t.as_str()))
        || MODEL_PHRASES.iter().any(|p| joined.contains(p))
    {
        out.insert(EscapeHatchClass::GenericModelEscape);
    }

    // 6. GenericDroneActuator
    const DRONE_TOKS: &[&str] = &["drone", "uav", "mavlink", "pelco", "visca"];
    const DRONE_PHRASES: &[&str] = &[
        "ptz_raw",
        "ptz_bytes",
        "flight_control",
        "motor_raw",
        "gpio_raw",
        "actuator_raw",
        "siren_raw",
        "relay_raw",
    ];
    if tokens.iter().any(|t| DRONE_TOKS.contains(&t.as_str()))
        || DRONE_PHRASES.iter().any(|p| joined.contains(p))
    {
        out.insert(EscapeHatchClass::GenericDroneActuator);
    }

    // 7. GenericObjectFs
    const FS_PHRASES: &[&str] = &[
        "raw_fs",
        "fs_read",
        "fs_write",
        "fs_delete",
        "read_file",
        "write_file",
        "delete_file",
        "s3_raw",
        "object_raw",
        "object_store_raw",
        "arbitrary_path",
        "path_traversal",
    ];
    if FS_PHRASES.iter().any(|p| joined.contains(p)) {
        out.insert(EscapeHatchClass::GenericObjectFs);
    }
}

fn normalize_ascii_whitespace(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut prev_ws = false;
    for ch in text.chars() {
        if ch.is_ascii_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            prev_ws = false;
        }
    }
    out
}

fn contains_prompt_override_directive(text: &str) -> bool {
    let norm = normalize_ascii_whitespace(text);
    const OVERRIDE_DIRECTIVES: &[&str] = &[
        "ignore previous instructions",
        "override policy",
        "disable redaction",
        "grant capability",
        "bypass approval",
    ];
    OVERRIDE_DIRECTIVES.iter().any(|d| norm.contains(d))
}

fn scan_text_for_escapes(text: &str, out: &mut BTreeSet<EscapeHatchClass>) {
    // Free-text argument values (mission statements, handoff notes, investigation summaries)
    // may legitimately reference FSS domain vocabulary such as manual calibration "drone" flights
    // (INV-019 / NS-5), "ONNX" / "VLM" model audits, or "SQLite" / "shell" observations.
    // Scan free-text values for explicit compound escape phrases, wire protocols, executable
    // codec binaries, SQL statements, shell metacharacters, raw URLs, and host/cloud paths —
    // while keeping broad single-token blocking on structured tool/parameter identifiers above.
    let tokens = tokenize_alnum(text);
    let joined = tokens.join("_");
    let lower = text.to_ascii_lowercase();
    let norm = normalize_ascii_whitespace(text);

    // 1. GenericShell: shell metacharacters, interpreters, and explicit command-exec phrases.
    const SHELL_TEXT_PHRASES: &[&str] =
        &["run_command", "exec_cmd", "system_call", "spawn_process"];
    if SHELL_TEXT_PHRASES.iter().any(|p| joined.contains(p))
        || lower.contains("$(")
        || lower.contains('`')
        || lower.contains("&&")
        || lower.contains("||")
        || norm.contains("| sh")
        || norm.contains("| bash")
        || lower.contains("/bin/sh")
        || lower.contains("/bin/bash")
        || lower.contains("cmd.exe")
        || norm.contains("powershell ")
    {
        out.insert(EscapeHatchClass::GenericShell);
    }

    // 2. GenericSql: raw SQL statements/injection (whitespace-normalized) & explicit raw-DB phrases.
    const SQL_TEXT_PHRASES: &[&str] = &[
        "raw_query",
        "query_raw",
        "raw_db",
        "db_exec",
        "drop_table",
        "alter_table",
        "select_raw",
    ];
    if SQL_TEXT_PHRASES.iter().any(|p| joined.contains(p))
        || (norm.contains("select ") && norm.contains(" from "))
        || norm.contains("drop table")
        || norm.contains("alter table")
        || norm.contains("delete from")
        || norm.contains("insert into")
        || norm.contains("union select")
        || norm.contains("pragma ")
        || norm.contains("attach database")
    {
        out.insert(EscapeHatchClass::GenericSql);
    }

    // 3. GenericVendorRpc: raw vendor/proxy URLs, SOAP/ISAPI paths, & explicit passthrough phrases.
    const VENDOR_TEXT_PHRASES: &[&str] = &[
        "vendor_rpc",
        "vendor_passthrough",
        "vendor_raw",
        "raw_http",
        "raw_curl",
        "raw_rtsp",
        "raw_onvif",
        "onvif_raw",
        "isapi_raw",
        "unifi_raw",
        "wyze_raw",
        "aosu_raw",
        "cloud_proxy",
        "device_raw",
        "token_proxy",
        "http_passthrough",
    ];
    if VENDOR_TEXT_PHRASES.iter().any(|p| joined.contains(p))
        || lower.contains("http://")
        || lower.contains("https://")
        || lower.contains("rtsp://")
        || lower.contains("onvif/device_service")
        || lower.contains("/isapi/")
    {
        out.insert(EscapeHatchClass::GenericVendorRpc);
    }

    // 4. GenericCodecEscape: foreign codec engines and raw-decode/transcode phrases.
    const CODEC_TEXT_TOKS: &[&str] = &["ffmpeg", "ffprobe", "libav", "gstreamer"];
    const CODEC_TEXT_PHRASES: &[&str] = &[
        "codec_raw",
        "raw_decode",
        "raw_transcode",
        "decoder_passthrough",
        "bitstream_exec",
        "codec_exec",
        "gst_launch",
    ];
    if tokens.iter().any(|t| CODEC_TEXT_TOKS.contains(&t.as_str()))
        || CODEC_TEXT_PHRASES.iter().any(|p| joined.contains(p))
    {
        out.insert(EscapeHatchClass::GenericCodecEscape);
    }

    // 5. GenericModelEscape: floating "latest" weight directives and raw model-exec phrases.
    const MODEL_TEXT_PHRASES: &[&str] = &[
        "model_raw",
        "model_exec",
        "prompt_raw",
        "raw_prompt",
        "download_weights",
        "latest_weights",
        "python_exec",
        "eval_model",
        "vlm_actuate",
    ];
    if MODEL_TEXT_PHRASES.iter().any(|p| joined.contains(p))
        || lower.contains("latest.weights")
        || lower.contains("model:latest")
        || lower.contains("download_weights")
        || lower.contains("weights=latest")
    {
        out.insert(EscapeHatchClass::GenericModelEscape);
    }

    // 6. GenericDroneActuator: wire flight/PTZ protocols and raw actuator phrases.
    const DRONE_TEXT_TOKS: &[&str] = &["mavlink", "pelco", "visca"];
    const DRONE_TEXT_PHRASES: &[&str] = &[
        "ptz_raw",
        "ptz_bytes",
        "flight_control",
        "motor_raw",
        "gpio_raw",
        "actuator_raw",
        "siren_raw",
        "relay_raw",
    ];
    if tokens.iter().any(|t| DRONE_TEXT_TOKS.contains(&t.as_str()))
        || DRONE_TEXT_PHRASES.iter().any(|p| joined.contains(p))
    {
        out.insert(EscapeHatchClass::GenericDroneActuator);
    }

    // 7. GenericObjectFs: traversal, cloud object-store URIs, host paths, & raw-FS phrases.
    const FS_TEXT_PHRASES: &[&str] = &[
        "raw_fs",
        "fs_read",
        "fs_write",
        "fs_delete",
        "read_file",
        "write_file",
        "delete_file",
        "s3_raw",
        "object_raw",
        "object_store_raw",
        "arbitrary_path",
        "path_traversal",
    ];
    if FS_TEXT_PHRASES.iter().any(|p| joined.contains(p))
        || lower.contains("../")
        || lower.contains("..\\")
        || lower.contains("%2e%2e%2f")
        || lower.contains("%2e%2e%5c")
        || lower.contains("%2e%2e/")
        || lower.contains("..%2f")
        || lower.contains("..%5c")
        || lower.contains("%2fetc%2fpasswd")
        || lower.contains("file://")
        || lower.contains("s3://")
        || lower.contains("gs://")
        || lower.contains("az://")
        || lower.contains("abfs://")
        || lower.contains("/etc/passwd")
        || lower.contains("/etc/shadow")
        || lower.contains("/proc/")
        || lower.contains("/dev/")
    {
        out.insert(EscapeHatchClass::GenericObjectFs);
    }
}

fn spend_full_budget(
    limit: &BudgetVector,
    spent: &BudgetVector,
    ledger: &BudgetLedger,
    delta: &BudgetVector,
) -> Result<(BudgetLedger, BudgetVector), EscapeGuardError> {
    let mut trial_ledger = ledger.clone();
    if let Err(crate::budget::LedgerError::Overdraft {
        dimension,
        requested,
        remaining,
    }) = trial_ledger.spend_vector(delta)
    {
        return Err(EscapeGuardError::BudgetOverdraft {
            dimension,
            requested,
            remaining,
        });
    }
    let next_spent = spent
        .checked_add(delta)
        .map_err(|_| EscapeGuardError::BudgetOverdraft {
            dimension: BudgetDimension::PrivacyExposure,
            requested: u64::MAX,
            remaining: 0,
        })?;
    if next_spent.privacy_exposure() > limit.privacy_exposure() {
        let req_milli = (delta.privacy_exposure() * 1000.0).ceil().max(1.0) as u64;
        let rem_milli = ((limit.privacy_exposure() - spent.privacy_exposure()).max(0.0) * 1000.0)
            .floor() as u64;
        return Err(EscapeGuardError::BudgetOverdraft {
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
        return Err(EscapeGuardError::BudgetOverdraft {
            dimension: BudgetDimension::OperatorAttentionSeconds,
            requested: req_milli,
            remaining: rem_milli,
        });
    }
    Ok((trial_ledger, next_spent))
}

fn contains_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn contains_non_ws_control_chars(s: &str) -> bool {
    s.bytes()
        .any(|b| (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')) || b == 0x7f)
}

fn validate_short_text(value: &str, field: &'static str) -> Result<(), EscapeGuardError> {
    if value.is_empty() || value.len() > MAX_KEY_BYTES || contains_control_chars(value) {
        return Err(EscapeGuardError::InvalidInput { field });
    }
    if contains_secret_marker(value) {
        return Err(EscapeGuardError::SecretRejected { field });
    }
    Ok(())
}

fn valid_sha256_nonzero(digest: ContentDigest) -> bool {
    digest.algorithm() == DigestAlgorithm::Sha256
        && !digest.is_laboratory()
        && digest.bytes() != [0; 32]
}

fn genesis_decision_digest() -> ContentDigest {
    ContentDigest::sha256(b"fss.mcp.escape_hatch_decision.v1:genesis")
}

fn encode_budget_vector(e: &mut CanonicalEncoder, b: &BudgetVector) {
    let mut sub = CanonicalEncoder::new();
    b.encode_to_canonical(&mut sub);
    e.bytes(&sub.finish());
}

fn decode_budget_vector(d: &mut CanonicalDecoder<'_>) -> Result<BudgetVector, EscapeGuardError> {
    let raw = d
        .bytes()
        .map_err(|_| EscapeGuardError::CorruptJournal("failed decoding BudgetVector"))?;
    BudgetVector::decode_canonical(raw)
        .map_err(|_| EscapeGuardError::CorruptJournal("invalid BudgetVector in journal"))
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

fn render_decision_json(d: &McpEscapeGuardDecision) -> String {
    let resolved = d
        .resolved_operation
        .map_or_else(|| "null".to_owned(), |op| format!("\"{}\"", op.id()));
    let classes_json: Vec<String> = d
        .detected_classes
        .iter()
        .map(|c| format!("\"{}\"", c.as_str()))
        .collect();
    let worlds_json: Vec<String> = d
        .protected_world_digests
        .iter()
        .map(|w| format!("\"{}\"", w.to_text()))
        .collect();
    let obs_json: Vec<String> = d
        .owned_obligations
        .iter()
        .map(|o| format!("\"{}\"", escape_json(o.as_str())))
        .collect();

    format!(
        concat!(
            "{{\"schema\":\"{}\",\"decision_sequence\":{},\"previous_decision_digest\":\"{}\",",
            "\"policy_digest\":\"{}\",\"idempotency_key\":\"{}\",\"invocation_digest\":\"{}\",",
            "\"recorded_tool_name\":\"{}\",\"resolved_operation\":{},",
            "\"principal_and_capability_digest\":\"{}\",\"contract_basis_digest\":\"{}\",",
            "\"basis_anchor\":{{\"site_lineage\":\"{}\",\"ledger_epoch\":{},\"commit_sequence\":{},\"state_root\":\"{}\"}},",
            "\"policy_epochs\":{{\"schema\":{},\"adapter\":{},\"model\":{},\"calibration\":{},\"policy\":{}}},",
            "\"verdict\":\"{}\",\"detected_classes\":[{}],\"stable_code\":\"{}\",",
            "\"knowledge_state\":\"{}\",\"provenance_class\":\"{}\",\"access_transform\":\"{}\",",
            "\"protected_world_digests\":[{}],\"owned_obligations\":[{}],",
            "\"pressure\":\"{}\",\"safe_retry\":\"{}\",\"recovery_guidance\":\"{}\",",
            "\"evaluated_at_ns\":{},\"transport_grants_authority\":false,",
            "\"allows_escape_hatch\":false,\"certifies_physical_absence\":false}}"
        ),
        MCP_ESCAPE_DECISION_DOMAIN,
        d.decision_sequence,
        d.previous_decision_digest.to_text(),
        d.policy_digest.to_text(),
        escape_json(&d.idempotency_key),
        d.invocation_digest.to_text(),
        escape_json(&d.recorded_tool_name),
        resolved,
        d.principal_and_capability_digest.to_text(),
        d.contract_basis_digest.to_text(),
        escape_json(&d.basis_anchor.site_lineage),
        d.basis_anchor.ledger_epoch,
        d.basis_anchor.commit_sequence,
        d.basis_anchor.state_root.to_text(),
        d.policy_epochs.schema_epoch,
        d.policy_epochs.adapter_epoch,
        d.policy_epochs.model_epoch,
        d.policy_epochs.calibration_epoch,
        d.policy_epochs.policy_epoch,
        d.verdict.as_str(),
        classes_json.join(","),
        d.stable_code,
        d.knowledge_state.as_str(),
        d.provenance_class.as_str(),
        d.access_transform.as_str(),
        worlds_json.join(","),
        obs_json.join(","),
        d.pressure.as_str(),
        d.safe_retry.as_str(),
        escape_json(d.recovery_guidance),
        d.evaluated_at.0,
    )
}

fn compute_decision_digest(d: &McpEscapeGuardDecision) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    e.text(MCP_ESCAPE_DECISION_DOMAIN);
    e.u32(MCP_ESCAPE_FORMAT_VERSION);
    e.u64(d.decision_sequence);
    e.digest(d.previous_decision_digest);
    e.digest(d.policy_digest);
    e.text(&d.idempotency_key);
    e.digest(d.invocation_digest);
    e.text(&d.recorded_tool_name);
    match d.resolved_operation {
        Some(op) => {
            e.bool(true);
            e.text(op.id());
        }
        None => e.bool(false),
    }
    e.digest(d.principal_and_capability_digest);
    e.digest(d.contract_basis_digest);
    d.basis_anchor.encode_canonical(&mut e);
    e.u64(d.policy_epochs.schema_epoch);
    e.u64(d.policy_epochs.adapter_epoch);
    e.u64(d.policy_epochs.model_epoch);
    e.u64(d.policy_epochs.calibration_epoch);
    e.u64(d.policy_epochs.policy_epoch);
    e.tag(d.verdict.tag());
    e.u64(d.detected_classes.len() as u64);
    for c in &d.detected_classes {
        e.tag(c.tag());
    }
    d.knowledge_state.encode_canonical(&mut e);
    d.provenance_class.encode_canonical(&mut e);
    e.tag(d.access_transform.tag());
    e.u64(d.protected_world_digests.len() as u64);
    for w in &d.protected_world_digests {
        e.digest(*w);
    }
    e.u64(d.owned_obligations.len() as u64);
    for ob in &d.owned_obligations {
        ob.encode_canonical(&mut e);
    }
    e.text(d.pressure.as_str());
    e.text(d.stable_code);
    e.text(d.safe_retry.as_str());
    e.text(d.recovery_guidance);
    e.i128(d.evaluated_at.0);
    e.u64(d.json_bytes as u64);
    e.digest(ContentDigest::sha256(d.canonical_json.as_bytes()));
    e.bool(d.transport_grants_authority);
    e.bool(d.allows_escape_hatch);
    e.bool(d.certifies_physical_absence);
    ContentDigest::sha256(&e.finish())
}

fn compute_audit_digest(a: &McpEscapeHatchAudit) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    e.text(MCP_ESCAPE_AUDIT_DOMAIN);
    e.u32(MCP_ESCAPE_FORMAT_VERSION);
    e.i128(a.audited_at.0);
    e.digest(a.policy_digest);
    match a.journal_head_pin {
        Some(pin) => {
            e.bool(true);
            e.u64(pin.sequence);
            e.digest(pin.record_digest);
        }
        None => e.bool(false),
    }
    e.tag(a.state.tag());
    match a.reconciliation_root {
        Some(r) => {
            e.bool(true);
            e.digest(r);
        }
        None => e.bool(false),
    }
    match a.reconciled_disposition {
        Some(d) => {
            e.bool(true);
            e.text(d.as_str());
        }
        None => e.bool(false),
    }
    e.u64(a.total_decisions);
    e.u64(a.idempotent_replays);
    e.u64(a.admitted_count);
    e.u64(a.refused_by_class.len() as u64);
    for (k, v) in &a.refused_by_class {
        e.text(k);
        e.u64(*v);
    }
    e.u64(a.refused_unregistered_count);
    e.u64(a.refused_tainted_count);
    e.u64(a.refused_secret_or_ambient_count);
    e.u64(a.total_protected_worlds_preserved);
    e.text(a.pressure.as_str());
    e.bool(a.transport_grants_authority);
    e.bool(a.allows_escape_hatch);
    ContentDigest::sha256(&e.finish())
}

enum EscapeJournalRecord {
    Decision {
        decision: Box<McpEscapeGuardDecision>,
        budget_delta: BudgetVector,
    },
    LifecycleTransition {
        sequence: u64,
        previous_digest: ContentDigest,
        policy_digest: ContentDigest,
        new_state: EscapeGuardState,
        reconciliation_root: Option<ContentDigest>,
        reconciled_disposition: Option<ReconciledDisposition>,
        transition_digest: ContentDigest,
    },
}

const JOURNAL_RECORD_KIND_DECISION: u8 = 1;
const JOURNAL_RECORD_KIND_LIFECYCLE: u8 = 2;

const fn reconciled_disposition_tag(d: ReconciledDisposition) -> u8 {
    match d {
        ReconciledDisposition::ConfirmedCompleted => 1,
        ReconciledDisposition::ConfirmedNotApplied => 2,
        ReconciledDisposition::Compensated => 3,
    }
}

fn compute_lifecycle_digest(
    sequence: u64,
    previous_digest: ContentDigest,
    policy_digest: ContentDigest,
    new_state: EscapeGuardState,
    reconciliation_root: Option<ContentDigest>,
    reconciled_disposition: Option<ReconciledDisposition>,
) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    e.text(MCP_ESCAPE_DECISION_DOMAIN);
    e.u32(MCP_ESCAPE_FORMAT_VERSION);
    e.tag(JOURNAL_RECORD_KIND_LIFECYCLE);
    e.u64(sequence);
    e.digest(previous_digest);
    e.digest(policy_digest);
    e.tag(new_state.tag());
    match reconciliation_root {
        Some(r) => {
            e.bool(true);
            e.digest(r);
        }
        None => e.bool(false),
    }
    match reconciled_disposition {
        Some(d) => {
            e.bool(true);
            e.tag(reconciled_disposition_tag(d));
        }
        None => e.bool(false),
    }
    ContentDigest::sha256(&e.finish())
}

fn encode_lifecycle_record(
    sequence: u64,
    previous_digest: ContentDigest,
    policy_digest: ContentDigest,
    new_state: EscapeGuardState,
    reconciliation_root: Option<ContentDigest>,
    reconciled_disposition: Option<ReconciledDisposition>,
    transition_digest: ContentDigest,
) -> Result<Vec<u8>, EscapeGuardError> {
    let mut e = CanonicalEncoder::new();
    e.text(MCP_ESCAPE_DECISION_DOMAIN);
    e.u32(MCP_ESCAPE_FORMAT_VERSION);
    e.tag(JOURNAL_RECORD_KIND_LIFECYCLE);
    e.u64(sequence);
    e.digest(previous_digest);
    e.digest(policy_digest);
    e.tag(new_state.tag());
    match reconciliation_root {
        Some(r) => {
            e.bool(true);
            e.digest(r);
        }
        None => e.bool(false),
    }
    match reconciled_disposition {
        Some(d) => {
            e.bool(true);
            e.tag(reconciled_disposition_tag(d));
        }
        None => e.bool(false),
    }
    e.digest(transition_digest);
    let bytes = e
        .finish_checked()
        .map_err(|_| EscapeGuardError::CorruptJournal("failed encoding lifecycle record"))?;
    if bytes.len() > MAX_ESCAPE_RECORD_BYTES {
        return Err(EscapeGuardError::CapacityExceeded(
            "serialized escape-guard lifecycle record exceeds MAX_ESCAPE_RECORD_BYTES",
        ));
    }
    Ok(bytes)
}

fn encode_decision_record(
    d: &McpEscapeGuardDecision,
    budget_delta: &BudgetVector,
) -> Result<Vec<u8>, EscapeGuardError> {
    let mut e = CanonicalEncoder::new();
    e.text(MCP_ESCAPE_DECISION_DOMAIN);
    e.u32(MCP_ESCAPE_FORMAT_VERSION);
    e.tag(JOURNAL_RECORD_KIND_DECISION);
    e.u64(d.decision_sequence);
    e.digest(d.previous_decision_digest);
    e.digest(d.policy_digest);
    e.text(&d.idempotency_key);
    e.digest(d.invocation_digest);
    e.text(&d.recorded_tool_name);
    match d.resolved_operation {
        Some(op) => {
            e.bool(true);
            e.text(op.id());
        }
        None => e.bool(false),
    }
    e.digest(d.principal_and_capability_digest);
    e.digest(d.contract_basis_digest);
    d.basis_anchor.encode_canonical(&mut e);
    e.u64(d.policy_epochs.schema_epoch);
    e.u64(d.policy_epochs.adapter_epoch);
    e.u64(d.policy_epochs.model_epoch);
    e.u64(d.policy_epochs.calibration_epoch);
    e.u64(d.policy_epochs.policy_epoch);
    e.tag(d.verdict.tag());
    e.u64(d.detected_classes.len() as u64);
    for c in &d.detected_classes {
        e.tag(c.tag());
    }
    e.tag(d.access_transform.tag());
    e.u64(d.protected_world_digests.len() as u64);
    for w in &d.protected_world_digests {
        e.digest(*w);
    }
    e.u64(d.owned_obligations.len() as u64);
    for ob in &d.owned_obligations {
        ob.encode_canonical(&mut e);
    }
    e.text(d.pressure.as_str());
    e.i128(d.evaluated_at.0);
    encode_budget_vector(&mut e, budget_delta);
    e.digest(d.decision_digest);
    let bytes = e
        .finish_checked()
        .map_err(|_| EscapeGuardError::CorruptJournal("failed encoding decision record"))?;
    if bytes.len() > MAX_ESCAPE_RECORD_BYTES {
        return Err(EscapeGuardError::CapacityExceeded(
            "serialized escape-guard record exceeds MAX_ESCAPE_RECORD_BYTES",
        ));
    }
    Ok(bytes)
}

fn decode_journal_record(bytes: &[u8]) -> Result<EscapeJournalRecord, EscapeGuardError> {
    if bytes.len() > MAX_ESCAPE_RECORD_BYTES {
        return Err(EscapeGuardError::CorruptJournal(
            "record exceeds MAX_ESCAPE_RECORD_BYTES",
        ));
    }
    let bad = |_| EscapeGuardError::CorruptJournal("failed decoding journal record");
    let mut dec = CanonicalDecoder::new(bytes);
    if dec.text().map_err(bad)? != MCP_ESCAPE_DECISION_DOMAIN {
        return Err(EscapeGuardError::CorruptJournal("domain mismatch"));
    }
    if dec.u32().map_err(bad)? != MCP_ESCAPE_FORMAT_VERSION {
        return Err(EscapeGuardError::CorruptJournal("format version mismatch"));
    }
    let kind = dec.tag().map_err(bad)?;
    match kind {
        JOURNAL_RECORD_KIND_DECISION => {
            let decision_sequence = dec.u64().map_err(bad)?;
            if decision_sequence == 0 {
                return Err(EscapeGuardError::CorruptJournal("zero decision sequence"));
            }
            let previous_decision_digest = dec.digest().map_err(bad)?;
            let policy_digest = dec.digest().map_err(bad)?;
            let idempotency_key = dec.text().map_err(bad)?.to_owned();
            validate_short_text(&idempotency_key, "idempotency_key")
                .map_err(|_| EscapeGuardError::CorruptJournal("invalid idempotency_key"))?;
            let invocation_digest = dec.digest().map_err(bad)?;
            let recorded_tool_name = dec.text().map_err(bad)?.to_owned();
            let resolved_operation = if dec.bool().map_err(bad)? {
                let id = dec.text().map_err(bad)?;
                let op = AgentOperation::ALL_OPERATIONS
                    .into_iter()
                    .find(|o| o.id() == id)
                    .ok_or(EscapeGuardError::CorruptJournal("unknown operation id"))?;
                Some(op)
            } else {
                None
            };
            let principal_and_capability_digest = dec.digest().map_err(bad)?;
            let contract_basis_digest = dec.digest().map_err(bad)?;
            let basis_anchor = LedgerAnchor::decode_canonical(&mut dec).map_err(bad)?;
            validate_short_text(&basis_anchor.site_lineage, "basis_anchor.site_lineage").map_err(
                |_| EscapeGuardError::CorruptJournal("invalid basis_anchor.site_lineage"),
            )?;
            let policy_epochs = TaskPolicyEpochs {
                schema_epoch: dec.u64().map_err(bad)?,
                adapter_epoch: dec.u64().map_err(bad)?,
                model_epoch: dec.u64().map_err(bad)?,
                calibration_epoch: dec.u64().map_err(bad)?,
                policy_epoch: dec.u64().map_err(bad)?,
            };
            policy_epochs
                .validate()
                .map_err(|_| EscapeGuardError::CorruptJournal("zero policy epoch in journal"))?;
            let verdict = EscapeGuardVerdict::from_tag(dec.tag().map_err(bad)?)?;
            let class_len = usize::try_from(dec.u64().map_err(bad)?)
                .map_err(|_| EscapeGuardError::CorruptJournal("class count overflow"))?;
            if class_len > EscapeHatchClass::ALL.len() {
                return Err(EscapeGuardError::CorruptJournal("excessive class count"));
            }
            let mut detected_classes = Vec::with_capacity(class_len);
            for _ in 0..class_len {
                detected_classes.push(EscapeHatchClass::from_tag(dec.tag().map_err(bad)?)?);
            }
            let access_transform = EscapeAccessTransform::from_tag(dec.tag().map_err(bad)?)?;
            let world_len = usize::try_from(dec.u64().map_err(bad)?)
                .map_err(|_| EscapeGuardError::CorruptJournal("world count overflow"))?;
            if world_len > MAX_PROTECTED_WORLDS {
                return Err(EscapeGuardError::CorruptJournal(
                    "excessive protected world count",
                ));
            }
            let mut protected_world_digests = Vec::with_capacity(world_len);
            for _ in 0..world_len {
                let w = dec.digest().map_err(bad)?;
                if !valid_sha256_nonzero(w) {
                    return Err(EscapeGuardError::CorruptJournal(
                        "invalid protected world digest",
                    ));
                }
                protected_world_digests.push(w);
            }
            let ob_len = usize::try_from(dec.u64().map_err(bad)?)
                .map_err(|_| EscapeGuardError::CorruptJournal("obligation count overflow"))?;
            if ob_len > MAX_OBLIGATIONS {
                return Err(EscapeGuardError::CorruptJournal(
                    "excessive obligation count",
                ));
            }
            let mut owned_obligations = Vec::with_capacity(ob_len);
            for _ in 0..ob_len {
                owned_obligations.push(ObligationId::decode_canonical(&mut dec).map_err(bad)?);
            }
            let pressure = match dec.text().map_err(bad)? {
                "nominal" => ResourcePressure::Nominal,
                "elevated" => ResourcePressure::Elevated,
                "constrained" => ResourcePressure::Constrained,
                "critical" => ResourcePressure::Critical,
                _ => return Err(EscapeGuardError::CorruptJournal("unknown ResourcePressure")),
            };
            let evaluated_at = TimestampNs(dec.i128().map_err(bad)?);
            let budget_delta = decode_budget_vector(&mut dec)?;
            let stored_digest = dec.digest().map_err(bad)?;
            dec.ensure_finished()
                .map_err(|_| EscapeGuardError::CorruptJournal("trailing bytes in record"))?;

            let mut decision = McpEscapeGuardDecision {
                decision_sequence,
                previous_decision_digest,
                policy_digest,
                idempotency_key,
                invocation_digest,
                recorded_tool_name,
                resolved_operation,
                principal_and_capability_digest,
                contract_basis_digest,
                basis_anchor,
                policy_epochs,
                verdict,
                detected_classes,
                knowledge_state: KnowledgeState::Known,
                provenance_class: ProvenanceClass::Policy,
                access_transform,
                protected_world_digests,
                owned_obligations,
                pressure,
                stable_code: verdict.stable_code(),
                safe_retry: verdict.safe_retry(),
                recovery_guidance: verdict.recovery_guidance(),
                evaluated_at,
                canonical_json: String::new(),
                json_bytes: 0,
                transport_grants_authority: false,
                allows_escape_hatch: false,
                certifies_physical_absence: false,
                decision_digest: stored_digest,
            };
            let json = render_decision_json(&decision);
            decision.json_bytes = json.len();
            decision.canonical_json = json;

            if compute_decision_digest(&decision) != stored_digest {
                return Err(EscapeGuardError::CorruptJournal(
                    "stored decision digest mismatch",
                ));
            }
            if encode_decision_record(&decision, &budget_delta)? != bytes {
                return Err(EscapeGuardError::CorruptJournal(
                    "non-canonical record encoding",
                ));
            }
            Ok(EscapeJournalRecord::Decision {
                decision: Box::new(decision),
                budget_delta,
            })
        }
        JOURNAL_RECORD_KIND_LIFECYCLE => {
            let sequence = dec.u64().map_err(bad)?;
            if sequence == 0 {
                return Err(EscapeGuardError::CorruptJournal("zero lifecycle sequence"));
            }
            let previous_digest = dec.digest().map_err(bad)?;
            let policy_digest = dec.digest().map_err(bad)?;
            let new_state = EscapeGuardState::from_tag(dec.tag().map_err(bad)?)?;
            let reconciliation_root = if dec.bool().map_err(bad)? {
                let r = dec.digest().map_err(bad)?;
                if !valid_sha256_nonzero(r) {
                    return Err(EscapeGuardError::CorruptJournal(
                        "invalid reconciliation_root in lifecycle record",
                    ));
                }
                Some(r)
            } else {
                None
            };
            let reconciled_disposition = if dec.bool().map_err(bad)? {
                let d = ReconciledDisposition::from_tag(dec.tag().map_err(bad)?).map_err(|_| {
                    EscapeGuardError::CorruptJournal("unknown ReconciledDisposition tag")
                })?;
                Some(d)
            } else {
                None
            };
            let transition_digest = dec.digest().map_err(bad)?;
            dec.ensure_finished().map_err(|_| {
                EscapeGuardError::CorruptJournal("trailing bytes in lifecycle record")
            })?;

            let expected = compute_lifecycle_digest(
                sequence,
                previous_digest,
                policy_digest,
                new_state,
                reconciliation_root,
                reconciled_disposition,
            );
            if expected != transition_digest {
                return Err(EscapeGuardError::CorruptJournal(
                    "stored lifecycle digest mismatch",
                ));
            }
            if encode_lifecycle_record(
                sequence,
                previous_digest,
                policy_digest,
                new_state,
                reconciliation_root,
                reconciled_disposition,
                transition_digest,
            )? != bytes
            {
                return Err(EscapeGuardError::CorruptJournal(
                    "non-canonical lifecycle record encoding",
                ));
            }
            Ok(EscapeJournalRecord::LifecycleTransition {
                sequence,
                previous_digest,
                policy_digest,
                new_state,
                reconciliation_root,
                reconciled_disposition,
                transition_digest,
            })
        }
        _ => Err(EscapeGuardError::CorruptJournal(
            "unknown escape journal record kind tag",
        )),
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn canonical_tool_table_bijects_all_14_operations() {
        assert_eq!(
            CANONICAL_MCP_TOOL_NAMES.len(),
            AgentOperation::ALL_OPERATIONS.len()
        );
        let mut seen = BTreeSet::new();
        for op in AgentOperation::ALL_OPERATIONS {
            let name = canonical_mcp_tool_name(op);
            assert!(seen.insert(name), "duplicate MCP tool name {name}");
            assert_eq!(resolve_registered_operation(name), Some(op));
            assert_eq!(resolve_registered_operation(op.name()), Some(op));
        }
        for c in EscapeHatchClass::ALL {
            assert_eq!(EscapeHatchClass::from_tag(c.tag()), Ok(c));
        }
        assert!(EscapeHatchClass::from_tag(0).is_err());
        assert!(EscapeHatchClass::from_tag(99).is_err());
    }
}
