#![forbid(unsafe_code)]
//! Request-owned MCP runtime regions, cooperative cancellation, and non-truncating output bounds
//! (`FSS-177`, `fss-x4a.25.2`; invariants `INV-099`, `INV-105`, `INV-108`, `INV-115`).
//!
//! Every MCP `tools/call` executes inside an explicit canonical `Process -> Property -> Operations`
//! [`RegionTree`] owned by [`AuthorityCx`] with a monotonically narrowed [`BudgetVector`], a
//! registered canonical [`fss_core::effect::Obligation`], and a deterministic four-valued
//! [`CancellationLifecycle`] (`Completed | Cancelled | Failed | Indeterminate`).
//!
//! Guarantees:
//! - **Single semantic operation registry (`INV-099`, `INV-115`):** only MCP tool names present in
//!   [`crate::crosswalk::lookup_by_mcp_tool_name`] are admitted; transports cannot invent or
//!   redefine verbs.
//! - **Zero transport-granted effect authority:** request regions hold an empty capability grant
//!   set; authority always stays with the native owner.
//! - **Cooperative cancellation & drain (`notifications/cancelled`):** bounded cancellation
//!   tracking prevents pre-cancelled requests from executing and signals active requests through
//!   [`McpCancelToken`]; non-cooperative drains surface honest [`CancelOutcome::Indeterminate`]
//!   with explicit reconciliation guidance rather than silent cancellation or fake completion.
//! - **Non-truncating bounded outputs (`INV-108`):** responses exceeding
//!   [`MAX_MCP_TOOL_OUTPUT_BYTES`] or [`MAX_MCP_WIRE_RESPONSE_BYTES`] are refused cleanly without
//!   mid-object truncation, preserving explicit state uncertainty and `wait` reconciliation
//!   guidance.
//! - **Zero leaked obligations / zero orphan regions (`FORMAL-001`, `INV-006`):** every closed
//!   request region verifies subtree quiescence via [`QuiescenceProof`] and zero leaked
//!   obligations before sealing its canonical [`McpRequestRegionReceipt`].

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use fss_core::json_input::MAX_MCP_TOOL_OUTPUT_BYTES;
use fss_core::{
    BudgetVector, BudgetVectorSpec, CanonicalEncoder, ContentDigest, OperationId, RegionId,
    RegionKind, RegionTree, RootAuthoritySpec, TimestampNs,
};
use fss_runtime::authority::{AuthorityCx, AuthorityError};
use fss_runtime::cancellation::{CancelOutcome, CancellationLifecycle, DrainStep};
use fss_runtime::obligation::{ObligationTerminal, new_obligation, tree_report};

use crate::crosswalk::{REGISTERED_OPERATION_CROSSWALK, lookup_by_mcp_tool_name};

/// Registered digest domain for closed MCP request-region receipts
/// (`SCHEMA-DOMAIN-MCP-REQUEST-REGION-001`).
pub const MCP_REQUEST_REGION_RECEIPT_DOMAIN: &str = "fss.mcp.request_region_receipt.v1";

/// Maximum concurrently open MCP request regions owned by one server instance.
pub const MAX_MCP_CONCURRENT_REQUESTS: usize = 64;

/// Maximum cancellation notifications retained in the bounded FIFO ring.
pub const MAX_TRACKED_CANCELLED_REQUEST_IDS: usize = 1024;

/// Maximum closed request-region receipts retained in memory for audit/inspection.
pub const MAX_RETAINED_REQUEST_RECEIPTS: usize = 256;

/// Maximum serialized JSON-RPC response wire frame size in bytes (8 MiB, covers JSON escaping of
/// 4 MiB semantic output while bounding worst-case wire amplification).
pub const MAX_MCP_WIRE_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// Maximum byte length of a bounded JSON-RPC request ID key (accommodates worst-case JSON escaping
/// of a 128-byte JSON-RPC string ID without spuriously rejecting valid caller IDs).
pub const MAX_REQUEST_ID_KEY_BYTES: usize = 1024;

/// Maximum byte length of a bounded cancellation or failure reason string.
pub const MAX_MCP_REASON_BYTES: usize = 512;

/// Default cooperative drain timeout for one MCP request region (5 seconds in nanoseconds).
pub const DEFAULT_REQUEST_DRAIN_TIMEOUT_NS: u64 = 5_000_000_000;

/// Canonical non-truncating refusal body emitted when tool output exceeds `MAX_MCP_TOOL_OUTPUT_BYTES`.
pub const OUTPUT_CEILING_REFUSAL_TEXT: &str = "FSS response exceeded the MCP byte ceiling. No response was truncated. Native state or an effect may already be committed. Inspect retained operations with wait and follow native reconciliation or retry guidance before further action. Request a smaller view or page.";

/// Default per-server cumulative budget envelope for MCP request-region scoping.
#[must_use]
pub fn default_server_budget() -> BudgetVector {
    BudgetVector::new(BudgetVectorSpec {
        latency_ms: 600_000,
        tokens: 1_000_000,
        bytes: 64 * 1024 * 1024,
        model_calls: 1_000,
        cpu_millis: 600_000,
        accelerator_millis: 0,
        energy_millijoules: 1_000_000,
        network_bytes: 0,
        storage_operations: 100_000,
        ..BudgetVectorSpec::ZERO
    })
    .unwrap_or_else(|_| BudgetVector::default())
}

/// Default per-request budget envelope narrowed from [`default_server_budget`].
#[must_use]
pub fn default_request_budget() -> BudgetVector {
    BudgetVector::new(BudgetVectorSpec {
        latency_ms: 60_000,
        tokens: 16_000,
        bytes: MAX_MCP_TOOL_OUTPUT_BYTES as u64,
        model_calls: 32,
        cpu_millis: 60_000,
        accelerator_millis: 0,
        energy_millijoules: 100_000,
        network_bytes: 0,
        storage_operations: 4_096,
        ..BudgetVectorSpec::ZERO
    })
    .unwrap_or_else(|_| BudgetVector::default())
}

/// Cooperative cancellation signal shared between the MCP transport and an in-flight request region.
#[derive(Clone, Debug)]
pub struct McpCancelToken {
    cancelled: Arc<AtomicBool>,
}

impl McpCancelToken {
    #[must_use]
    fn new() -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Signals cooperative cancellation.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    /// Returns `true` if cooperative cancellation has been requested.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }
}

/// Typed fail-closed errors returned by MCP request-region management.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum McpRegionError {
    /// Tool name is not present in the canonical FSS operation crosswalk (`INV-099`, `INV-115`).
    UnregisteredTool {
        /// Rejected tool name.
        tool_name: String,
    },
    /// Request ID was empty or exceeded `MAX_REQUEST_ID_KEY_BYTES`.
    InvalidRequestId,
    /// A request with the same JSON-RPC ID is already active.
    DuplicateActiveRequestId {
        /// Colliding request ID key.
        request_id: String,
    },
    /// Active request regions reached `MAX_MCP_CONCURRENT_REQUESTS`.
    RequestCapacityExhausted {
        /// Active count at refusal.
        active: usize,
        /// Hard maximum.
        limit: usize,
    },
    /// A `notifications/cancelled` frame cancelled this request before dispatch.
    PreCancelled {
        /// Cancelled request ID key.
        request_id: String,
        /// Bounded cancellation reason supplied by client or default.
        reason: String,
    },
    /// Requested budget exceeded server allowance or underlying region authority refused scope.
    AuthorityRefused(String),
    /// Region closure failed or detected leaked obligations/children.
    ClosureFailed(String),
    /// Receipt digest verification detected tampering or corruption.
    ReceiptTampered,
}

impl fmt::Display for McpRegionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnregisteredTool { tool_name } => {
                write!(f, "unregistered MCP tool '{tool_name}'")
            }
            Self::InvalidRequestId => write!(f, "invalid or over-bound MCP request id"),
            Self::DuplicateActiveRequestId { request_id } => {
                write!(f, "duplicate active MCP request id '{request_id}'")
            }
            Self::RequestCapacityExhausted { active, limit } => {
                write!(
                    f,
                    "MCP active request capacity exhausted ({active}/{limit})"
                )
            }
            Self::PreCancelled { request_id, reason } => {
                write!(
                    f,
                    "MCP request '{request_id}' cancelled before execution: {reason}"
                )
            }
            Self::AuthorityRefused(msg) => write!(f, "MCP request region authority refused: {msg}"),
            Self::ClosureFailed(msg) => write!(f, "MCP request region closure failed: {msg}"),
            Self::ReceiptTampered => write!(f, "MCP request region receipt digest mismatch"),
        }
    }
}

impl std::error::Error for McpRegionError {}

/// Execution outcome reported by the request handler when closing its owned region.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum McpExecutionOutcome {
    /// Request completed normally and returned a valid response envelope.
    Completed,
    /// Request observed cooperative cancellation and drained cleanly before returning.
    Cancelled {
        /// Bounded cancellation reason.
        reason: String,
    },
    /// Request failed with an expected domain error or contained panic quarantine.
    Failed {
        /// Bounded failure reason (never secret-bearing).
        reason: String,
        /// Whether this failure came from a quarantined panic unwind.
        panic_quarantined: bool,
    },
    /// Request work did not drain cooperatively before the deadline or left an ambiguous effect.
    Indeterminate {
        /// Bounded uncertainty explanation.
        reason: String,
    },
}

/// Non-truncating bounded output projection over a tool's semantic response bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BoundedToolOutput {
    /// Semantic response fit within `MAX_MCP_TOOL_OUTPUT_BYTES` unchanged.
    WithinBounds {
        /// Unchanged native semantic response bytes.
        text: String,
        /// Preserved error flag from native exit identity.
        is_error: bool,
        /// Observed semantic payload length in bytes.
        actual_bytes: usize,
    },
    /// Semantic response exceeded `MAX_MCP_TOOL_OUTPUT_BYTES` and was refused whole without
    /// mid-object truncation.
    BudgetExceeded {
        /// Concise non-truncated refusal guidance (`< 1024` bytes).
        text: String,
        /// Observed semantic payload length in bytes.
        actual_bytes: usize,
        /// Enforced ceiling in bytes.
        max_bytes: usize,
    },
}

impl BoundedToolOutput {
    /// Enforces `MAX_MCP_TOOL_OUTPUT_BYTES` without ever truncating mid-object.
    #[must_use]
    pub fn enforce(output: &str, failed: bool) -> Self {
        Self::enforce_with_limit(output, failed, MAX_MCP_TOOL_OUTPUT_BYTES)
    }

    /// Enforces an explicit caller ceiling (clamped to `<= MAX_MCP_TOOL_OUTPUT_BYTES`) without
    /// ever truncating mid-object.
    #[must_use]
    pub fn enforce_with_limit(output: &str, failed: bool, limit_bytes: usize) -> Self {
        let effective_limit = limit_bytes.min(MAX_MCP_TOOL_OUTPUT_BYTES);
        let actual_bytes = output.len();
        if actual_bytes > effective_limit {
            Self::BudgetExceeded {
                text: OUTPUT_CEILING_REFUSAL_TEXT.to_owned(),
                actual_bytes,
                max_bytes: effective_limit,
            }
        } else {
            Self::WithinBounds {
                text: output.to_owned(),
                is_error: failed,
                actual_bytes,
            }
        }
    }

    /// Returns the bounded output text to place into MCP tool content.
    #[must_use]
    pub fn text(&self) -> &str {
        match self {
            Self::WithinBounds { text, .. } | Self::BudgetExceeded { text, .. } => text,
        }
    }

    /// Returns `true` if MCP `isError` must be set.
    #[must_use]
    pub const fn is_error(&self) -> bool {
        match self {
            Self::WithinBounds { is_error, .. } => *is_error,
            Self::BudgetExceeded { .. } => true,
        }
    }

    /// Returns `true` if the semantic byte ceiling was exceeded.
    #[must_use]
    pub const fn budget_exceeded(&self) -> bool {
        matches!(self, Self::BudgetExceeded { .. })
    }

    /// Returns the original semantic output byte count prior to bounding.
    #[must_use]
    pub const fn actual_bytes(&self) -> usize {
        match self {
            Self::WithinBounds { actual_bytes, .. } | Self::BudgetExceeded { actual_bytes, .. } => {
                *actual_bytes
            }
        }
    }
}

/// Checks whether a complete serialized JSON-RPC wire response fits within
/// [`MAX_MCP_WIRE_RESPONSE_BYTES`]. Returns `false` if wire escaping pushed the frame over limit.
#[must_use]
pub const fn wire_frame_within_ceiling(wire_bytes: usize) -> bool {
    wire_bytes <= MAX_MCP_WIRE_RESPONSE_BYTES
}

/// Live request-owned canonical region scope (`Process -> Property -> Operations`).
pub struct McpRequestRegion {
    manager_binding: Arc<()>,
    sequence: u64,
    request_id_key: String,
    tool_name: String,
    operation_id: String,
    opened_at: TimestampNs,
    cancel_token: McpCancelToken,
    tree: RegionTree,
    process_cx: AuthorityCx,
    property_cx: AuthorityCx,
    request_cx: AuthorityCx,
    obligation_id: fss_core::ObligationId,
    worker_id: String,
    lifecycle: CancellationLifecycle,
}

impl McpRequestRegion {
    /// Monotone request sequence number within the owning server.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Canonical request region identifier.
    #[must_use]
    pub fn region_id(&self) -> &RegionId {
        self.request_cx.region()
    }

    /// JSON-RPC request ID key bound to this region.
    #[must_use]
    pub fn request_id_key(&self) -> &str {
        &self.request_id_key
    }

    /// Registered MCP tool name bound to this region.
    #[must_use]
    pub fn tool_name(&self) -> &str {
        &self.tool_name
    }

    /// Canonical FSS `AOP-*` operation ID mapped from the crosswalk.
    #[must_use]
    pub fn operation_id(&self) -> &str {
        &self.operation_id
    }

    /// Clones the cooperative cancellation token for passing into request execution.
    #[must_use]
    pub fn cancel_token(&self) -> McpCancelToken {
        self.cancel_token.clone()
    }

    /// Checks whether cooperative cancellation has been requested on either the token or canonical
    /// `AuthorityCx`.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancel_token.is_cancelled()
            || self
                .request_cx
                .is_cancel_requested(&self.tree)
                .unwrap_or(true)
    }

    /// Requests cooperative cancellation of this request's canonical region and lifecycle.
    pub fn request_cancel(&mut self, now: TimestampNs) {
        self.cancel_token.cancel();
        let _ = self.request_cx.request_cancellation(&mut self.tree, now);
        self.lifecycle.request(timestamp_to_u64(now));
    }

    /// Returns the number of currently pending (non-terminal) obligations in the request tree.
    #[must_use]
    pub fn pending_obligations(&self) -> usize {
        tree_report(&self.tree).iter().map(|r| r.leaked.len()).sum()
    }
}

/// Immutable, tamper-evident receipt sealed when an MCP request region closes cleanly.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct McpRequestRegionReceipt {
    /// Monotone request sequence within the server instance.
    pub sequence: u64,
    /// JSON-RPC request ID key.
    pub request_id_key: String,
    /// Canonical request `RegionId`.
    pub region_id: String,
    /// Registered MCP tool name.
    pub tool_name: String,
    /// Canonical `AOP-*` operation ID from `fss_cli::crosswalk`.
    pub operation_id: String,
    /// Fixed launcher principal audit label.
    pub principal: String,
    /// SHA-256 digest of the launcher-fixed deployment root path.
    pub deployment_root_digest: ContentDigest,
    /// Request open timestamp.
    pub opened_at: TimestampNs,
    /// Request region finalize timestamp.
    pub closed_at: TimestampNs,
    /// Terminal four-valued cancellation lifecycle outcome.
    pub terminal_outcome: CancelOutcome,
    /// Whether a panic unwind was quarantined inside this request region.
    pub panic_quarantined: bool,
    /// Original semantic output byte length.
    pub output_bytes: usize,
    /// Whether the semantic output ceiling was exceeded (non-truncating refusal).
    pub output_budget_exceeded: bool,
    /// Number of leaked obligations detected at finalize (always `0` for closed regions).
    pub leaked_obligations_count: usize,
    /// Canonical digest of the root `QuiescenceProof` emitted on subtree closure.
    pub quiescence_proof_digest: ContentDigest,
    /// Domain-separated canonical receipt digest under [`MCP_REQUEST_REGION_RECEIPT_DOMAIN`].
    pub receipt_digest: ContentDigest,
}

impl McpRequestRegionReceipt {
    /// Independently recomputes and verifies [`Self::receipt_digest`] and zero-leak invariants.
    pub fn verify(&self) -> Result<(), McpRegionError> {
        if self.leaked_obligations_count != 0 {
            return Err(McpRegionError::ClosureFailed(
                "closed request receipt reported non-zero leaked obligations".to_owned(),
            ));
        }
        let expected = compute_receipt_digest(self);
        if expected != self.receipt_digest {
            return Err(McpRegionError::ReceiptTampered);
        }
        Ok(())
    }
}

fn compute_receipt_digest(r: &McpRequestRegionReceipt) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    e.text(MCP_REQUEST_REGION_RECEIPT_DOMAIN);
    e.u64(r.sequence);
    e.text(&r.request_id_key);
    e.text(&r.region_id);
    e.text(&r.tool_name);
    e.text(&r.operation_id);
    e.text(&r.principal);
    e.digest(r.deployment_root_digest);
    e.i128(r.opened_at.0);
    e.i128(r.closed_at.0);
    match &r.terminal_outcome {
        CancelOutcome::Completed => {
            e.text("completed");
            e.text("");
        }
        CancelOutcome::Cancelled => {
            e.text("cancelled");
            e.text("");
        }
        CancelOutcome::Failed { reason } => {
            e.text("failed");
            e.text(reason);
        }
        CancelOutcome::Indeterminate { reason } => {
            e.text("indeterminate");
            e.text(reason);
        }
    }
    e.bool(r.panic_quarantined);
    e.u64(r.output_bytes as u64);
    e.bool(r.output_budget_exceeded);
    e.u64(r.leaked_obligations_count as u64);
    e.digest(r.quiescence_proof_digest);
    ContentDigest::sha256(&e.finish())
}

fn timestamp_to_u64(ts: TimestampNs) -> u64 {
    if ts.0 <= 0 {
        0
    } else {
        u64::try_from(ts.0).unwrap_or(u64::MAX)
    }
}

fn bound_reason(reason: &str) -> String {
    if reason.len() <= MAX_MCP_REASON_BYTES {
        reason.to_owned()
    } else {
        let mut end = MAX_MCP_REASON_BYTES;
        while end > 0 && !reason.is_char_boundary(end) {
            end -= 1;
        }
        reason[..end].to_owned()
    }
}

/// Bounded owner of all MCP request regions, cancellation notifications, and closed region receipts.
pub struct McpRequestRegionManager {
    manager_binding: Arc<()>,
    deployment_root_digest: ContentDigest,
    principal: String,
    server_budget: BudgetVector,
    drain_timeout_ns: u64,
    next_sequence: u64,
    active_tokens: BTreeMap<String, McpCancelToken>,
    cancelled_order: VecDeque<String>,
    cancelled_reasons: BTreeMap<String, String>,
    retained_receipts: VecDeque<McpRequestRegionReceipt>,
    total_cancelled_notifications: u64,
}

impl McpRequestRegionManager {
    /// Creates a new bounded request-region manager for one fixed MCP server scope.
    #[must_use]
    pub fn new(
        deployment_root_digest: ContentDigest,
        principal: String,
        server_budget: BudgetVector,
        drain_timeout_ns: u64,
    ) -> Self {
        Self {
            manager_binding: Arc::new(()),
            deployment_root_digest,
            principal,
            server_budget,
            drain_timeout_ns: drain_timeout_ns.max(1),
            next_sequence: 1,
            active_tokens: BTreeMap::new(),
            cancelled_order: VecDeque::new(),
            cancelled_reasons: BTreeMap::new(),
            retained_receipts: VecDeque::new(),
            total_cancelled_notifications: 0,
        }
    }

    /// Number of currently active (open, unclosed) request regions.
    #[must_use]
    pub fn active_request_count(&self) -> usize {
        self.active_tokens.len()
    }

    /// Fixed launcher principal audit label bound to this manager.
    #[must_use]
    pub fn principal(&self) -> &str {
        &self.principal
    }

    /// Total `notifications/cancelled` records admitted by this server.
    #[must_use]
    pub const fn cancelled_notification_count(&self) -> u64 {
        self.total_cancelled_notifications
    }

    /// Retained closed request-region receipts (bounded by [`MAX_RETAINED_REQUEST_RECEIPTS`]).
    #[must_use]
    pub fn retained_receipts(&self) -> &VecDeque<McpRequestRegionReceipt> {
        &self.retained_receipts
    }

    /// Most recently closed request-region receipt, if any.
    #[must_use]
    pub fn last_receipt(&self) -> Option<&McpRequestRegionReceipt> {
        self.retained_receipts.back()
    }

    /// Records a bounded MCP `notifications/cancelled` signal.
    ///
    /// If `request_id_key` is currently active, signals its cooperative [`McpCancelToken`]
    /// immediately. Otherwise stores it in the bounded FIFO ring so a pipelined or reordered
    /// request with the same ID refuses execution fail-closed.
    pub fn record_cancel_notification(&mut self, request_id_key: &str, reason: Option<&str>) {
        if request_id_key.is_empty() || request_id_key.len() > MAX_REQUEST_ID_KEY_BYTES {
            return;
        }
        let reason_text = bound_reason(reason.unwrap_or("client requested cancellation"));
        self.total_cancelled_notifications = self.total_cancelled_notifications.saturating_add(1);
        if let Some(token) = self.active_tokens.get(request_id_key) {
            token.cancel();
        }
        if !self.cancelled_reasons.contains_key(request_id_key) {
            while self.cancelled_order.len() >= MAX_TRACKED_CANCELLED_REQUEST_IDS {
                if let Some(oldest) = self.cancelled_order.pop_front() {
                    self.cancelled_reasons.remove(&oldest);
                }
            }
            self.cancelled_order.push_back(request_id_key.to_owned());
        }
        self.cancelled_reasons
            .insert(request_id_key.to_owned(), reason_text);
    }

    /// Returns whether `request_id_key` has a pending cancellation notification.
    #[must_use]
    pub fn cancellation_reason(&self, request_id_key: &str) -> Option<&str> {
        self.cancelled_reasons
            .get(request_id_key)
            .map(String::as_str)
    }

    /// Opens an isolated canonical `Process -> Property -> Operations` region for one admitted MCP
    /// tool call.
    ///
    /// Fails closed on unregistered tool verbs, invalid/duplicate active request IDs, pre-cancelled
    /// requests, exhausted request capacity, or budget widening beyond `server_budget`.
    pub fn open_request_region(
        &mut self,
        request_id_key: &str,
        tool_name: &str,
        request_budget: BudgetVector,
        now: TimestampNs,
    ) -> Result<McpRequestRegion, McpRegionError> {
        if request_id_key.is_empty() || request_id_key.len() > MAX_REQUEST_ID_KEY_BYTES {
            return Err(McpRegionError::InvalidRequestId);
        }
        let entry =
            lookup_by_mcp_tool_name(tool_name).ok_or_else(|| McpRegionError::UnregisteredTool {
                tool_name: tool_name.to_owned(),
            })?;
        if self.active_tokens.contains_key(request_id_key) {
            return Err(McpRegionError::DuplicateActiveRequestId {
                request_id: request_id_key.to_owned(),
            });
        }
        if let Some(reason) = self.cancelled_reasons.remove(request_id_key) {
            self.cancelled_order.retain(|id| id != request_id_key);
            return Err(McpRegionError::PreCancelled {
                request_id: request_id_key.to_owned(),
                reason,
            });
        }
        if self.active_tokens.len() >= MAX_MCP_CONCURRENT_REQUESTS {
            return Err(McpRegionError::RequestCapacityExhausted {
                active: self.active_tokens.len(),
                limit: MAX_MCP_CONCURRENT_REQUESTS,
            });
        }

        let seq = self.next_sequence;
        let trace_id = format!("trace:mcp-req-{seq}");
        let op_id_str = format!("op:mcp-{}-{seq}", entry.operation_id.to_ascii_lowercase());
        let op_id = OperationId::parse(op_id_str)
            .map_err(|e| McpRegionError::AuthorityRefused(e.to_string()))?;

        // Transport regions intentionally hold ZERO capabilities: no transport grants effect
        // authority (`INV-099`). Native handlers enforce exact deployment/session authority.
        let make_spec = |budgets: BudgetVector| RootAuthoritySpec {
            trace_id: trace_id.clone(),
            operation_id: op_id.clone(),
            principal: self.principal.clone(),
            capabilities: Vec::new(),
            deadline: Some(TimestampNs(
                now.0.saturating_add(i128::from(self.drain_timeout_ns)),
            )),
            priority: 10,
            budgets,
            privacy_scope: "privacy:mcp-transport".to_owned(),
            retention_scope: "retention:mcp-request-ephemeral".to_owned(),
            anchor_universe: self.deployment_root_digest,
            generation: seq,
        };

        let proc_id = RegionId::new(format!("region:mcp-proc-{seq}"))
            .map_err(|e| McpRegionError::AuthorityRefused(e.to_string()))?;
        let prop_id = RegionId::new(format!("region:mcp-prop-{seq}"))
            .map_err(|e| McpRegionError::AuthorityRefused(e.to_string()))?;
        let req_id = RegionId::new(format!("region:mcp-req-{seq}"))
            .map_err(|e| McpRegionError::AuthorityRefused(e.to_string()))?;

        let (mut process_cx, mut tree) = AuthorityCx::root(
            make_spec(self.server_budget),
            proc_id,
            RegionKind::Process,
            self.server_budget,
            now,
        )
        .map_err(|e: AuthorityError| McpRegionError::AuthorityRefused(e.to_string()))?;

        let mut property_cx = process_cx
            .scope_down(
                &mut tree,
                prop_id,
                RegionKind::Property,
                self.server_budget,
                make_spec(self.server_budget),
                now,
            )
            .map_err(|e: AuthorityError| McpRegionError::AuthorityRefused(e.to_string()))?;

        let request_cx = property_cx
            .scope_down(
                &mut tree,
                req_id,
                RegionKind::Operations,
                request_budget,
                make_spec(request_budget),
                now,
            )
            .map_err(|e: AuthorityError| McpRegionError::AuthorityRefused(e.to_string()))?;

        let obligation = new_obligation(
            format!("obligation:mcp-req-{seq}"),
            op_id,
            format!("MCP request {request_id_key} ({tool_name}) reaches terminal bounded response or explicit reconciliation"),
        )
        .map_err(|e| McpRegionError::AuthorityRefused(e.to_string()))?;
        let obligation_id = obligation.obligation_id.clone();
        request_cx
            .register_obligation(&mut tree, obligation)
            .map_err(|e| McpRegionError::AuthorityRefused(e.to_string()))?;

        let worker_id = format!("worker:mcp-req-{seq}");
        let lifecycle = CancellationLifecycle::new([worker_id.clone()], self.drain_timeout_ns);
        let cancel_token = McpCancelToken::new();

        let next_sequence = seq.checked_add(1).ok_or_else(|| {
            McpRegionError::AuthorityRefused("MCP request sequence exhausted".to_owned())
        })?;
        self.next_sequence = next_sequence;
        self.active_tokens
            .insert(request_id_key.to_owned(), cancel_token.clone());

        Ok(McpRequestRegion {
            manager_binding: Arc::clone(&self.manager_binding),
            sequence: seq,
            request_id_key: request_id_key.to_owned(),
            tool_name: tool_name.to_owned(),
            operation_id: entry.operation_id.to_owned(),
            opened_at: now,
            cancel_token,
            tree,
            process_cx,
            property_cx,
            request_cx,
            obligation_id,
            worker_id,
            lifecycle,
        })
    }

    /// Finalizes a request region through canonical `request_drain -> begin_drain -> finalize`
    /// subtree closure, verifying zero leaked obligations and sealing a verifiable
    /// [`McpRequestRegionReceipt`].
    pub fn close_request_region(
        &mut self,
        mut region: McpRequestRegion,
        outcome: McpExecutionOutcome,
        output_bytes: usize,
        output_budget_exceeded: bool,
        now: TimestampNs,
    ) -> Result<McpRequestRegionReceipt, McpRegionError> {
        if !Arc::ptr_eq(&self.manager_binding, &region.manager_binding) {
            return Err(McpRegionError::AuthorityRefused(
                "request region does not belong to this manager instance".to_owned(),
            ));
        }

        // Release the active request slot and clear any in-flight cancellation notice
        // immediately: `region` has been moved out of active service even if closure fails,
        // and a cancellation for this request must not spuriously pre-cancel a later request
        // that reuses the same JSON-RPC ID.
        self.active_tokens.remove(&region.request_id_key);
        if self
            .cancelled_reasons
            .remove(&region.request_id_key)
            .is_some()
        {
            self.cancelled_order
                .retain(|id| id != &region.request_id_key);
        }

        let close_ts = TimestampNs(now.0.max(region.opened_at.0));
        let close_u64 = timestamp_to_u64(close_ts);

        let (
            panic_quarantined,
            terminal_outcome,
            obligation_terminal,
            proof_digest,
            recon_note,
            drain_reason,
        ) = match outcome {
            McpExecutionOutcome::Completed => {
                region.lifecycle.work_completed();
                region.lifecycle.begin_drain(close_u64);
                region
                    .lifecycle
                    .worker_done(&region.worker_id)
                    .map_err(|e| McpRegionError::ClosureFailed(e.to_string()))?;
                let final_out = match region.lifecycle.drive(close_u64) {
                    DrainStep::Finalized(out) => out,
                    _ => region
                        .lifecycle
                        .outcome()
                        .cloned()
                        .unwrap_or(CancelOutcome::Completed),
                };
                (
                    false,
                    final_out,
                    ObligationTerminal::Completed,
                    Some(ContentDigest::sha256(
                        format!("mcp:completed:{}:{output_bytes}", region.sequence).as_bytes(),
                    )),
                    None,
                    "mcp request complete".to_owned(),
                )
            }
            McpExecutionOutcome::Cancelled { reason } => {
                let bounded = bound_reason(&reason);
                region.lifecycle.request(close_u64);
                region.lifecycle.begin_drain(close_u64);
                region
                    .lifecycle
                    .worker_done(&region.worker_id)
                    .map_err(|e| McpRegionError::ClosureFailed(e.to_string()))?;
                let final_out = match region.lifecycle.drive(close_u64) {
                    DrainStep::Finalized(out) => out,
                    _ => region
                        .lifecycle
                        .outcome()
                        .cloned()
                        .unwrap_or(CancelOutcome::Cancelled),
                };
                (
                    false,
                    final_out,
                    ObligationTerminal::Drained,
                    None,
                    None,
                    bounded,
                )
            }
            McpExecutionOutcome::Failed {
                reason,
                panic_quarantined,
            } => {
                let bounded = bound_reason(&reason);
                region.lifecycle.work_failed(bounded.clone());
                region.lifecycle.begin_drain(close_u64);
                region
                    .lifecycle
                    .worker_done(&region.worker_id)
                    .map_err(|e| McpRegionError::ClosureFailed(e.to_string()))?;
                let final_out = match region.lifecycle.drive(close_u64) {
                    DrainStep::Finalized(out) => out,
                    _ => region
                        .lifecycle
                        .outcome()
                        .cloned()
                        .unwrap_or(CancelOutcome::Failed {
                            reason: bounded.clone(),
                        }),
                };
                (
                    panic_quarantined,
                    final_out,
                    ObligationTerminal::Failed,
                    None,
                    None,
                    bounded,
                )
            }
            McpExecutionOutcome::Indeterminate { reason } => {
                let bounded = bound_reason(&reason);
                // Simulate/drive non-cooperative drain expiry past drain_timeout_ns so the
                // cancellation machine honestly finalizes as `CancelOutcome::Indeterminate`.
                region.lifecycle.request(close_u64);
                region.lifecycle.begin_drain(close_u64);
                let deadline_u64 = close_u64.saturating_add(self.drain_timeout_ns);
                let final_out = match region.lifecycle.drive(deadline_u64) {
                    DrainStep::Finalized(CancelOutcome::Indeterminate { reason: stranded }) => {
                        CancelOutcome::Indeterminate {
                            reason: bound_reason(&format!("{bounded}; {stranded}")),
                        }
                    }
                    _ => CancelOutcome::Indeterminate {
                        reason: bounded.clone(),
                    },
                };
                (
                    false,
                    final_out,
                    ObligationTerminal::Indeterminate,
                    None,
                    Some(bound_reason(&format!(
                        "reconciliation required: {bounded}; inspect retained operations with wait"
                    ))),
                    bounded,
                )
            }
        };

        region
            .request_cx
            .resolve_obligation(
                &mut region.tree,
                &region.obligation_id,
                obligation_terminal,
                proof_digest,
                recon_note.as_deref(),
            )
            .map_err(|e| McpRegionError::ClosureFailed(e.to_string()))?;

        // Close leaf Operations -> Property -> Process through canonical request -> drain -> finalize.
        let req_id = region.request_cx.region().clone();
        let prop_id = region.property_cx.region().clone();
        let proc_id = region.process_cx.region().clone();

        let close_node = |tree: &mut RegionTree,
                          id: &RegionId|
         -> Result<fss_core::QuiescenceProof, McpRegionError> {
            let state = tree
                .get(id)
                .map_err(|e| McpRegionError::ClosureFailed(e.to_string()))?
                .state;
            if state == fss_core::RegionState::Active {
                tree.request_drain(id, Some(drain_reason.as_str()), close_ts)
                    .map_err(|e| McpRegionError::ClosureFailed(e.to_string()))?;
            }
            let state = tree
                .get(id)
                .map_err(|e| McpRegionError::ClosureFailed(e.to_string()))?
                .state;
            if state == fss_core::RegionState::DrainRequested {
                tree.begin_drain(id, close_ts)
                    .map_err(|e| McpRegionError::ClosureFailed(e.to_string()))?;
            }
            let state = tree
                .get(id)
                .map_err(|e| McpRegionError::ClosureFailed(e.to_string()))?
                .state;
            if state == fss_core::RegionState::Draining {
                tree.begin_finalize(id, close_ts)
                    .map_err(|e| McpRegionError::ClosureFailed(e.to_string()))?;
            }
            tree.finalize(id, close_ts)
                .map_err(|e| McpRegionError::ClosureFailed(e.to_string()))
        };

        let _req_proof = close_node(&mut region.tree, &req_id)?;
        let _ = region
            .property_cx
            .release_scope_reservation(&region.tree, &mut region.request_cx)
            .map_err(|e| McpRegionError::ClosureFailed(e.to_string()))?;

        let _prop_proof = close_node(&mut region.tree, &prop_id)?;
        let _ = region
            .process_cx
            .release_scope_reservation(&region.tree, &mut region.property_cx)
            .map_err(|e| McpRegionError::ClosureFailed(e.to_string()))?;

        let root_proof = close_node(&mut region.tree, &proc_id)?;

        let leaked_count: usize = tree_report(&region.tree)
            .iter()
            .map(|r| r.leaked.len())
            .sum();
        if leaked_count != 0 {
            return Err(McpRegionError::ClosureFailed(format!(
                "request region closed with {leaked_count} leaked obligations"
            )));
        }

        let quiescence_proof_digest = root_proof.proof_digest;

        let mut receipt = McpRequestRegionReceipt {
            sequence: region.sequence,
            request_id_key: region.request_id_key,
            region_id: req_id.as_str().to_owned(),
            tool_name: region.tool_name,
            operation_id: region.operation_id,
            principal: self.principal.clone(),
            deployment_root_digest: self.deployment_root_digest,
            opened_at: region.opened_at,
            closed_at: close_ts,
            terminal_outcome,
            panic_quarantined,
            output_bytes,
            output_budget_exceeded,
            leaked_obligations_count: leaked_count,
            quiescence_proof_digest,
            receipt_digest: ContentDigest::sha256(b""),
        };
        receipt.receipt_digest = compute_receipt_digest(&receipt);

        while self.retained_receipts.len() >= MAX_RETAINED_REQUEST_RECEIPTS {
            self.retained_receipts.pop_front();
        }
        self.retained_receipts.push_back(receipt.clone());
        Ok(receipt)
    }

    /// Signals cancellation on any active tokens during transport EOF/shutdown drain.
    pub fn cancel_all_active_on_eof(&mut self) -> usize {
        let count = self.active_tokens.len();
        for token in self.active_tokens.values() {
            token.cancel();
        }
        count
    }
}

/// Transport surface over which the single registered semantic operation registry
/// (`AOP-001`..`AOP-014`) may be projected (`IMP-FMCP-COGNITIVE-001`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum CognitiveTransportKind {
    /// Direct in-process Rust API oracle.
    DirectRustApi,
    /// Local CLI process surface (`fss ...`).
    LocalCli,
    /// Qualified local nonblocking stdio MCP transport (`fss-mcp`).
    McpStdioLocal,
    /// Loopback streamable HTTP MCP transport (requires explicit qualification).
    McpStreamableHttpLoopback,
    /// Remote authenticated MCP transport (unqualified until TLS+mTLS & cancellation proof).
    McpRemoteAuthenticated,
}

impl CognitiveTransportKind {
    /// Canonical stable string identifier for this transport kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DirectRustApi => "direct_rust_api",
            Self::LocalCli => "local_cli",
            Self::McpStdioLocal => "mcp_stdio_local",
            Self::McpStreamableHttpLoopback => "mcp_streamable_http_loopback",
            Self::McpRemoteAuthenticated => "mcp_remote_authenticated",
        }
    }
}

/// Explicit capability and qualification envelope declared by one transport surface.
///
/// Unqualified transports never claim CLI equivalence: verbs that depend on absent
/// guarantees are strictly omitted or projected with explicit [`NarrowerGuarantee`] tags.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransportQualificationProfile {
    /// Transport identity being projected.
    pub transport: CognitiveTransportKind,
    /// Whether the transport channel itself has retained authentication/isolation qualification.
    pub qualified_authenticated_channel: bool,
    /// Whether in-flight cooperative cancellation and bounded drain are enforced live.
    pub supports_live_cancellation: bool,
    /// Whether bounded follow/delta streaming is qualified without silent coalescing.
    pub supports_follow_stream: bool,
    /// Whether stateful session/investigation/effect/handoff verbs are qualified on this transport.
    pub supports_stateful_effect_verbs: bool,
    /// Non-truncating maximum output byte ceiling (`0` refuses all verbs fail-closed).
    pub max_output_bytes: usize,
}

impl TransportQualificationProfile {
    /// Fully qualified direct Rust API oracle profile.
    #[must_use]
    pub const fn direct_rust_api() -> Self {
        Self {
            transport: CognitiveTransportKind::DirectRustApi,
            qualified_authenticated_channel: true,
            supports_live_cancellation: true,
            supports_follow_stream: true,
            supports_stateful_effect_verbs: true,
            max_output_bytes: MAX_MCP_TOOL_OUTPUT_BYTES,
        }
    }

    /// Fully qualified local CLI oracle profile.
    #[must_use]
    pub const fn local_cli() -> Self {
        Self {
            transport: CognitiveTransportKind::LocalCli,
            qualified_authenticated_channel: true,
            supports_live_cancellation: true,
            supports_follow_stream: true,
            supports_stateful_effect_verbs: true,
            max_output_bytes: MAX_MCP_TOOL_OUTPUT_BYTES,
        }
    }

    /// Fully qualified local nonblocking stdio MCP transport (`fss-mcp`).
    #[must_use]
    pub const fn mcp_stdio_local() -> Self {
        Self {
            transport: CognitiveTransportKind::McpStdioLocal,
            qualified_authenticated_channel: true,
            supports_live_cancellation: true,
            supports_follow_stream: true,
            supports_stateful_effect_verbs: true,
            max_output_bytes: MAX_MCP_TOOL_OUTPUT_BYTES,
        }
    }

    /// Narrower loopback HTTP profile lacking live cooperative cancellation and follow streaming:
    /// stateful/effect/follow verbs are strictly omitted; read-only verbs declare narrower guarantees.
    #[must_use]
    pub const fn mcp_streamable_http_loopback_narrow(max_output_bytes: usize) -> Self {
        Self {
            transport: CognitiveTransportKind::McpStreamableHttpLoopback,
            qualified_authenticated_channel: true,
            supports_live_cancellation: false,
            supports_follow_stream: false,
            supports_stateful_effect_verbs: false,
            max_output_bytes,
        }
    }

    /// Unqualified remote MCP transport: omits every verb rather than claiming equivalence.
    #[must_use]
    pub const fn mcp_remote_unqualified() -> Self {
        Self {
            transport: CognitiveTransportKind::McpRemoteAuthenticated,
            qualified_authenticated_channel: false,
            supports_live_cancellation: false,
            supports_follow_stream: false,
            supports_stateful_effect_verbs: false,
            max_output_bytes: 0,
        }
    }
}

/// Specific guarantee narrowed relative to the full CLI / stdio MCP contract.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum NarrowerGuarantee {
    /// Transport cannot deliver live cooperative in-flight cancellation notices.
    NoLiveCooperativeCancellation,
    /// Transport cannot deliver continuous server-pushed follow deltas.
    NoServerPushedFollowStream,
    /// Transport enforces a smaller non-truncating output ceiling than [`MAX_MCP_TOOL_OUTPUT_BYTES`].
    ReducedOutputCeiling,
}

impl NarrowerGuarantee {
    /// Canonical stable string identifier for this narrowed guarantee.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoLiveCooperativeCancellation => "no_live_cooperative_cancellation",
            Self::NoServerPushedFollowStream => "no_server_pushed_follow_stream",
            Self::ReducedOutputCeiling => "reduced_output_ceiling",
        }
    }
}

/// Disposition of one canonical `AOP-*` verb under a specific transport qualification profile.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TransportVerbDisposition {
    /// Verb is projected with full semantic equivalence to the CLI/Rust oracle.
    AdmittedFull,
    /// Read-only verb is projected with explicitly declared narrower guarantees; never claims equivalence.
    AdmittedNarrower {
        /// Sorted non-empty set of guarantees narrower than full CLI/stdio equivalence.
        narrower_guarantees: Vec<NarrowerGuarantee>,
    },
    /// Verb is omitted by this transport rather than claiming false equivalence.
    Omitted {
        /// Explicit machine-readable reason for omission.
        reason: String,
        /// Stable registered error identity surfaced if a caller invokes the omitted verb.
        error_id: &'static str,
    },
}

/// Projected entry for one canonical `AOP-*` operation on one transport.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransportVerbProjection {
    /// Canonical operation identifier (`AOP-001`..`AOP-014`).
    pub operation_id: &'static str,
    /// Canonical semantic operation name (immutable across transports).
    pub operation_name: &'static str,
    /// Canonical CLI command from [`REGISTERED_OPERATION_CROSSWALK`].
    pub cli_command: &'static str,
    /// Canonical MCP tool name from [`REGISTERED_OPERATION_CROSSWALK`].
    pub mcp_tool_name: &'static str,
    /// Primary stable error identity from [`REGISTERED_OPERATION_CROSSWALK`].
    pub primary_error_id: &'static str,
    /// Transport-specific admission, narrowing, or omission disposition.
    pub disposition: TransportVerbDisposition,
    /// True only when full semantic equivalence with the CLI/Rust oracle is qualified.
    pub equivalence_claimed: bool,
    /// Always `false`: transport projection never grants ambient or effect authority.
    pub grants_effect_authority: bool,
}

/// Deterministic projection of the entire single semantic operation registry onto one transport.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransportRegistryProjection {
    /// Target transport kind.
    pub transport: CognitiveTransportKind,
    /// Exact profile used to compute this projection.
    pub profile: TransportQualificationProfile,
    /// Per-verb projections in canonical `AOP-001`..`AOP-014` order.
    pub entries: Vec<TransportVerbProjection>,
    /// Number of verbs admitted with full CLI/Rust equivalence.
    pub admitted_full_count: usize,
    /// Number of verbs admitted with explicit narrower guarantees.
    pub admitted_narrower_count: usize,
    /// Number of verbs strictly omitted because the transport is unqualified for them.
    pub omitted_count: usize,
    /// True only when every single registered verb is `AdmittedFull` with zero narrowing/omission.
    pub full_cli_equivalence_claimed: bool,
    /// Always `false`: transport projection never grants ambient or effect authority.
    pub grants_effect_authority: bool,
    /// Deterministic canonical SHA-256 digest of the projection.
    pub projection_digest: ContentDigest,
}

impl TransportRegistryProjection {
    /// Canonical MCP tool names exposed by this transport (omitted verbs strictly excluded).
    #[must_use]
    pub fn admitted_mcp_tool_names(&self) -> Vec<&'static str> {
        self.entries
            .iter()
            .filter(|e| !matches!(e.disposition, TransportVerbDisposition::Omitted { .. }))
            .map(|e| e.mcp_tool_name)
            .collect()
    }

    /// Canonical operation IDs omitted by this transport.
    #[must_use]
    pub fn omitted_operation_ids(&self) -> Vec<&'static str> {
        self.entries
            .iter()
            .filter(|e| matches!(e.disposition, TransportVerbDisposition::Omitted { .. }))
            .map(|e| e.operation_id)
            .collect()
    }

    /// Resolves an MCP tool name only if it is admitted on this transport (never admits unknown or omitted verbs).
    #[must_use]
    pub fn lookup_admitted_tool(&self, tool_name: &str) -> Option<&TransportVerbProjection> {
        self.entries.iter().find(|e| {
            e.mcp_tool_name == tool_name
                && !matches!(e.disposition, TransportVerbDisposition::Omitted { .. })
        })
    }
}

const fn is_follow_operation(operation_id: &str) -> bool {
    matches!(operation_id.as_bytes(), b"AOP-004")
}

const fn is_stateful_or_effect_operation(operation_id: &str) -> bool {
    matches!(
        operation_id.as_bytes(),
        b"AOP-001"
            | b"AOP-002"
            | b"AOP-006"
            | b"AOP-007"
            | b"AOP-008"
            | b"AOP-009"
            | b"AOP-010"
            | b"AOP-012"
            | b"AOP-013"
    )
}

/// Projects the single canonical semantic operation registry ([`REGISTERED_OPERATION_CROSSWALK`])
/// onto a transport using its explicit [`TransportQualificationProfile`] (`IMP-FMCP-COGNITIVE-001`).
///
/// Enforces:
/// - Single registry identity: transports cannot invent, rename, or widen semantic verbs.
/// - Fail-closed omission: unqualified channels, zero output ceilings, or missing live-cancellation /
///   stateful-effect / follow qualifications omit affected verbs (`ERR-AGENT-PROTOCOL-001`).
/// - Honest narrowing: read-only verbs projected without full guarantees explicitly declare every
///   [`NarrowerGuarantee`] and set `equivalence_claimed = false`.
/// - Zero transport-granted effect authority (`grants_effect_authority = false`).
#[must_use]
pub fn project_registry_for_transport(
    profile: TransportQualificationProfile,
) -> TransportRegistryProjection {
    let mut entries = Vec::with_capacity(REGISTERED_OPERATION_CROSSWALK.len());
    let mut admitted_full_count = 0_usize;
    let mut admitted_narrower_count = 0_usize;
    let mut omitted_count = 0_usize;

    for row in REGISTERED_OPERATION_CROSSWALK {
        let is_follow = is_follow_operation(row.operation_id);
        let is_stateful = is_stateful_or_effect_operation(row.operation_id);

        let disposition =
            if !profile.qualified_authenticated_channel || profile.max_output_bytes == 0 {
                TransportVerbDisposition::Omitted {
                    reason: "unqualified_transport_channel_or_output_ceiling".to_owned(),
                    error_id: "ERR-AGENT-PROTOCOL-001",
                }
            } else if is_follow
                && (!profile.supports_follow_stream || !profile.supports_live_cancellation)
            {
                TransportVerbDisposition::Omitted {
                    reason: "transport_lacks_qualified_follow_or_live_cancellation".to_owned(),
                    error_id: "ERR-AGENT-PROTOCOL-001",
                }
            } else if is_stateful
                && (!profile.supports_stateful_effect_verbs || !profile.supports_live_cancellation)
            {
                TransportVerbDisposition::Omitted {
                    reason: "transport_lacks_stateful_effect_or_live_cancellation_qualification"
                        .to_owned(),
                    error_id: "ERR-AGENT-PROTOCOL-001",
                }
            } else {
                let mut narrower = Vec::new();
                if !profile.supports_live_cancellation {
                    narrower.push(NarrowerGuarantee::NoLiveCooperativeCancellation);
                }
                if is_follow && !profile.supports_follow_stream {
                    narrower.push(NarrowerGuarantee::NoServerPushedFollowStream);
                }
                if profile.max_output_bytes < MAX_MCP_TOOL_OUTPUT_BYTES {
                    narrower.push(NarrowerGuarantee::ReducedOutputCeiling);
                }
                if narrower.is_empty() {
                    TransportVerbDisposition::AdmittedFull
                } else {
                    TransportVerbDisposition::AdmittedNarrower {
                        narrower_guarantees: narrower,
                    }
                }
            };

        let equivalence_claimed = matches!(disposition, TransportVerbDisposition::AdmittedFull);
        match &disposition {
            TransportVerbDisposition::AdmittedFull => admitted_full_count += 1,
            TransportVerbDisposition::AdmittedNarrower { .. } => admitted_narrower_count += 1,
            TransportVerbDisposition::Omitted { .. } => omitted_count += 1,
        }

        entries.push(TransportVerbProjection {
            operation_id: row.operation_id,
            operation_name: row.operation_name,
            cli_command: row.cli_command,
            mcp_tool_name: row.mcp_tool_name,
            primary_error_id: row.primary_error_id,
            disposition,
            equivalence_claimed,
            grants_effect_authority: false,
        });
    }

    let full_cli_equivalence_claimed = admitted_full_count == REGISTERED_OPERATION_CROSSWALK.len()
        && admitted_narrower_count == 0
        && omitted_count == 0;

    let mut enc = CanonicalEncoder::new();
    enc.text("imp-fmcp-cognitive-001:transport-projection");
    enc.text(profile.transport.as_str());
    enc.bool(profile.qualified_authenticated_channel);
    enc.bool(profile.supports_live_cancellation);
    enc.bool(profile.supports_follow_stream);
    enc.bool(profile.supports_stateful_effect_verbs);
    enc.u64(profile.max_output_bytes as u64);
    enc.u64(entries.len() as u64);
    for entry in &entries {
        enc.text(entry.operation_id);
        enc.text(entry.operation_name);
        enc.text(entry.mcp_tool_name);
        enc.bool(entry.equivalence_claimed);
        enc.bool(entry.grants_effect_authority);
        match &entry.disposition {
            TransportVerbDisposition::AdmittedFull => {
                enc.text("admitted_full");
            }
            TransportVerbDisposition::AdmittedNarrower {
                narrower_guarantees,
            } => {
                enc.text("admitted_narrower");
                enc.u64(narrower_guarantees.len() as u64);
                for g in narrower_guarantees {
                    enc.text(g.as_str());
                }
            }
            TransportVerbDisposition::Omitted { reason, error_id } => {
                enc.text("omitted");
                enc.text(reason);
                enc.text(error_id);
            }
        }
    }
    let projection_digest = ContentDigest::sha256(&enc.finish());

    TransportRegistryProjection {
        transport: profile.transport,
        profile,
        entries,
        admitted_full_count,
        admitted_narrower_count,
        omitted_count,
        full_cli_equivalence_claimed,
        grants_effect_authority: false,
        projection_digest,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancelled_active_request_clears_notice_for_reused_id()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut mgr = McpRequestRegionManager::new(
            ContentDigest::sha256(b"/unit/deployment"),
            "principal:test".to_owned(),
            default_server_budget(),
            DEFAULT_REQUEST_DRAIN_TIMEOUT_NS,
        );
        let region = mgr.open_request_region(
            "reuse-id-1",
            "query",
            default_request_budget(),
            TimestampNs(100),
        )?;
        let token = region.cancel_token();
        mgr.record_cancel_notification("reuse-id-1", Some("client aborted"));
        assert!(token.is_cancelled());
        assert_eq!(
            mgr.cancellation_reason("reuse-id-1"),
            Some("client aborted")
        );

        let receipt = mgr.close_request_region(
            region,
            McpExecutionOutcome::Cancelled {
                reason: "client aborted".to_owned(),
            },
            0,
            false,
            TimestampNs(110),
        )?;
        assert_eq!(receipt.terminal_outcome, CancelOutcome::Cancelled);
        assert_eq!(mgr.active_request_count(), 0);
        assert_eq!(mgr.cancellation_reason("reuse-id-1"), None);

        // Subsequent request reusing the same JSON-RPC ID must not be spuriously pre-cancelled.
        let reopened = mgr.open_request_region(
            "reuse-id-1",
            "query",
            default_request_budget(),
            TimestampNs(120),
        )?;
        let ok_receipt = mgr.close_request_region(
            reopened,
            McpExecutionOutcome::Completed,
            64,
            false,
            TimestampNs(130),
        )?;
        assert_eq!(ok_receipt.terminal_outcome, CancelOutcome::Completed);
        assert_eq!(mgr.active_request_count(), 0);
        Ok(())
    }

    #[test]
    fn closure_failure_releases_active_slot_and_cancel_record()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut mgr = McpRequestRegionManager::new(
            ContentDigest::sha256(b"/unit/deployment"),
            "principal:test".to_owned(),
            default_server_budget(),
            DEFAULT_REQUEST_DRAIN_TIMEOUT_NS,
        );
        let mut region = mgr.open_request_region(
            "fail-close-1",
            "query",
            default_request_budget(),
            TimestampNs(200),
        )?;
        // Register an extra unresolved obligation to force region closure to fail.
        let leaked = new_obligation(
            "obligation:injected-leak",
            OperationId::parse("op:injected-leak")?,
            "injected unresolved obligation to exercise error-path slot release",
        )?;
        region
            .request_cx
            .register_obligation(&mut region.tree, leaked)?;
        mgr.record_cancel_notification("fail-close-1", Some("cancel before failed close"));

        let err = mgr.close_request_region(
            region,
            McpExecutionOutcome::Completed,
            0,
            false,
            TimestampNs(210),
        );
        assert!(matches!(err, Err(McpRegionError::ClosureFailed(_))));
        assert_eq!(mgr.active_request_count(), 0);
        assert_eq!(mgr.cancellation_reason("fail-close-1"), None);

        // Slot and request ID must both be immediately reusable without wedging capacity.
        let reopened = mgr.open_request_region(
            "fail-close-1",
            "query",
            default_request_budget(),
            TimestampNs(220),
        )?;
        let receipt = mgr.close_request_region(
            reopened,
            McpExecutionOutcome::Completed,
            32,
            false,
            TimestampNs(230),
        )?;
        assert_eq!(receipt.terminal_outcome, CancelOutcome::Completed);
        assert_eq!(mgr.active_request_count(), 0);
        Ok(())
    }

    #[test]
    fn duplicate_active_request_does_not_steal_cancel_notice()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut mgr = McpRequestRegionManager::new(
            ContentDigest::sha256(b"/unit/deployment"),
            "principal:test".to_owned(),
            default_server_budget(),
            DEFAULT_REQUEST_DRAIN_TIMEOUT_NS,
        );
        let region = mgr.open_request_region(
            "active-cancel-1",
            "query",
            default_request_budget(),
            TimestampNs(300),
        )?;
        mgr.record_cancel_notification("active-cancel-1", Some("client aborted in-flight"));
        assert_eq!(
            mgr.cancellation_reason("active-cancel-1"),
            Some("client aborted in-flight")
        );

        // Duplicate open while active must fail with DuplicateActiveRequestId, never steal
        // the active request's cancellation reason or misclassify it as PreCancelled.
        let dup = mgr.open_request_region(
            "active-cancel-1",
            "query",
            default_request_budget(),
            TimestampNs(305),
        );
        assert!(matches!(
            dup,
            Err(McpRegionError::DuplicateActiveRequestId { ref request_id })
                if request_id == "active-cancel-1"
        ));
        assert_eq!(
            mgr.cancellation_reason("active-cancel-1"),
            Some("client aborted in-flight")
        );
        assert_eq!(mgr.active_request_count(), 1);

        let rec = mgr.close_request_region(
            region,
            McpExecutionOutcome::Cancelled {
                reason: "client aborted in-flight".to_owned(),
            },
            0,
            false,
            TimestampNs(310),
        )?;
        assert_eq!(rec.terminal_outcome, CancelOutcome::Cancelled);
        assert_eq!(mgr.active_request_count(), 0);
        assert_eq!(mgr.cancellation_reason("active-cancel-1"), None);
        Ok(())
    }

    #[test]
    fn foreign_region_cannot_close_or_hijack_other_manager_slot()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut mgr_a = McpRequestRegionManager::new(
            ContentDigest::sha256(b"/unit/deployment-a"),
            "principal:owner-a".to_owned(),
            default_server_budget(),
            DEFAULT_REQUEST_DRAIN_TIMEOUT_NS,
        );
        let mut mgr_b = McpRequestRegionManager::new(
            ContentDigest::sha256(b"/unit/deployment-b"),
            "principal:owner-b".to_owned(),
            default_server_budget(),
            DEFAULT_REQUEST_DRAIN_TIMEOUT_NS,
        );

        let region_a = mgr_a.open_request_region(
            "shared-id-1",
            "query",
            default_request_budget(),
            TimestampNs(400),
        )?;
        let region_b = mgr_b.open_request_region(
            "shared-id-1",
            "query",
            default_request_budget(),
            TimestampNs(401),
        )?;
        mgr_b.record_cancel_notification("shared-id-1", Some("keep-b-notice"));

        // Closing manager A's region against manager B must fail closed without erasing B's
        // active slot, cancel notice, or forging a receipt under B's principal/root.
        let err = mgr_b.close_request_region(
            region_a,
            McpExecutionOutcome::Completed,
            16,
            false,
            TimestampNs(405),
        );
        assert!(matches!(err, Err(McpRegionError::AuthorityRefused(_))));
        assert_eq!(mgr_b.active_request_count(), 1);
        assert_eq!(
            mgr_b.cancellation_reason("shared-id-1"),
            Some("keep-b-notice")
        );
        assert!(mgr_b.retained_receipts().is_empty());

        let rec_b = mgr_b.close_request_region(
            region_b,
            McpExecutionOutcome::Cancelled {
                reason: "keep-b-notice".to_owned(),
            },
            0,
            false,
            TimestampNs(410),
        )?;
        assert_eq!(rec_b.principal, "principal:owner-b");
        assert_eq!(rec_b.terminal_outcome, CancelOutcome::Cancelled);
        assert_eq!(mgr_b.active_request_count(), 0);
        Ok(())
    }
}
