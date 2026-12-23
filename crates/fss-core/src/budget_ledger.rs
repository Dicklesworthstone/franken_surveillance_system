#![forbid(unsafe_code)]
//! Affine double-entry budget conservation monoid across all 9 integer resource dimensions (`RC-90`).
//!
//! Grounds session budgets in Escrow / Bounded-Counter CRDTs (§8.12) and Affine `#[must_use]`
//! ownership (§5.3):
//!
//! For every dimension `d` in the 9 integer dimensions (`latency_ms`, `tokens`, `bytes`,
//! `model_calls`, `cpu_millis`, `accelerator_millis`, `energy_millijoules`, `network_bytes`,
//! `storage_operations`) and every grant epoch `e`:
//!
//! ```text
//! granted(d, e) + added(d, e)
//!   == available(d, e) + reserved(d, e) + settled(d, e) + indeterminate(d, e)
//! ```
//!
//! Conservation residual `granted + added - (available + reserved + settled + indeterminate)`
//! is verified equal to `0` at every transition, cold replay, escrow allocation, TTL reclaim,
//! and reconciliation.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::agent_response::SessionTokenLedger;
use crate::canonical::{CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder};
use crate::contract::{BudgetVector, BudgetVectorSpec, ContractError};
use crate::digest::ContentDigest;
use crate::ids::SessionId;
use crate::projection::{ResourcePressure, ResourceState};
use crate::time::TimestampNs;

/// Number of conserved integer resource dimensions tracked by the budget monoid.
pub const BUDGET_DIMENSION_COUNT: usize = 9;

/// Canonical names of the 9 conserved integer resource dimensions in wire order.
pub const BUDGET_DIMENSION_NAMES: [&str; BUDGET_DIMENSION_COUNT] = [
    "latency_ms",
    "tokens",
    "bytes",
    "model_calls",
    "cpu_millis",
    "accelerator_millis",
    "energy_millijoules",
    "network_bytes",
    "storage_operations",
];

/// Canonical format version tag for `BudgetJournalRecord` binary records.
pub const BUDGET_JOURNAL_RECORD_FORMAT_V1: &str = "fss.budget_journal_record.v1";

/// Stable error identity when a session budget cannot cover a reservation or settlement.
pub const ERR_AGENT_BUDGET_INSUFFICIENT_001: &str = "ERR-AGENT-BUDGET-INSUFFICIENT-001";
/// Stable error identity when double-entry conservation is violated during replay or validation.
pub const ERR_AGENT_BUDGET_CONSERVATION_001: &str = "ERR-AGENT-BUDGET-CONSERVATION-001";
/// Stable error identity when checked budget arithmetic would overflow.
pub const ERR_AGENT_BUDGET_OVERFLOW_001: &str = "ERR-AGENT-BUDGET-OVERFLOW-001";
/// Stable error identity when a caller replays a request ID with conflicting parameters.
pub const ERR_AGENT_BUDGET_REQUEST_CONFLICT_001: &str = "ERR-AGENT-BUDGET-REQUEST-CONFLICT-001";
/// Stable error identity when a replayed request ID still holds an unresolved indeterminate charge.
pub const ERR_AGENT_BUDGET_INDETERMINATE_001: &str = "ERR-AGENT-BUDGET-INDETERMINATE-001";
/// Stable error identity when a replayed request ID already has an in-flight reservation.
pub const ERR_AGENT_BUDGET_RESERVATION_INFLIGHT_001: &str =
    "ERR-AGENT-BUDGET-RESERVATION-INFLIGHT-001";
/// Stable error identity when a session budget journal is corrupt, truncated, or regressed.
pub const ERR_AGENT_SESSION_STORE_INVALID_001: &str = "ERR-AGENT-SESSION-STORE-INVALID-001";
/// Stable error identity when a legacy session journal lacks complete conservation evidence.
pub const ERR_AGENT_BUDGET_LEGACY_RENEWAL_001: &str = "ERR-AGENT-BUDGET-LEGACY-RENEWAL-001";

/// Exact integer vector across all 9 conserved resource dimensions of [`BudgetVector`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct BudgetDimensions9 {
    /// Wall-clock latency budget in milliseconds.
    pub latency_ms: u64,
    /// Output token budget.
    pub tokens: u64,
    /// Output and transfer byte budget.
    pub bytes: u64,
    /// Model invocation budget (widened to `u64` for overflow-safe summation).
    pub model_calls: u64,
    /// CPU budget in milliseconds.
    pub cpu_millis: u64,
    /// Accelerator budget in milliseconds.
    pub accelerator_millis: u64,
    /// Energy budget in millijoules.
    pub energy_millijoules: u64,
    /// Network budget in bytes.
    pub network_bytes: u64,
    /// Storage-operation budget.
    pub storage_operations: u64,
}

impl BudgetDimensions9 {
    /// Zero vector across all 9 dimensions.
    pub const ZERO: Self = Self {
        latency_ms: 0,
        tokens: 0,
        bytes: 0,
        model_calls: 0,
        cpu_millis: 0,
        accelerator_millis: 0,
        energy_millijoules: 0,
        network_bytes: 0,
        storage_operations: 0,
    };

    /// Constructs a vector carrying only a token quantity.
    #[must_use]
    pub const fn tokens_only(tokens: u64) -> Self {
        Self {
            tokens,
            ..Self::ZERO
        }
    }

    /// Extracts the 9 integer dimensions from a [`BudgetVector`].
    #[must_use]
    pub const fn from_budget_vector(v: &BudgetVector) -> Self {
        Self {
            latency_ms: v.latency_ms,
            tokens: v.tokens,
            bytes: v.bytes,
            model_calls: v.model_calls as u64,
            cpu_millis: v.cpu_millis,
            accelerator_millis: v.accelerator_millis,
            energy_millijoules: v.energy_millijoules,
            network_bytes: v.network_bytes,
            storage_operations: v.storage_operations,
        }
    }

    /// Converts back to a validated [`BudgetVector`] (zeroing non-integer floating dimensions).
    pub fn to_budget_vector(self) -> Result<BudgetVector, ContractError> {
        let model_calls =
            u32::try_from(self.model_calls).map_err(|_| ContractError::BudgetExhausted)?;
        BudgetVector::new(BudgetVectorSpec {
            latency_ms: self.latency_ms,
            tokens: self.tokens,
            bytes: self.bytes,
            model_calls,
            cpu_millis: self.cpu_millis,
            accelerator_millis: self.accelerator_millis,
            energy_millijoules: self.energy_millijoules,
            network_bytes: self.network_bytes,
            storage_operations: self.storage_operations,
            privacy_exposure: 0.0,
            operator_attention_seconds: 0.0,
        })
        .map_err(|_| ContractError::BudgetExhausted)
    }

    /// Returns all 9 dimension values in canonical order matching [`BUDGET_DIMENSION_NAMES`].
    #[must_use]
    pub const fn as_array(self) -> [u64; BUDGET_DIMENSION_COUNT] {
        [
            self.latency_ms,
            self.tokens,
            self.bytes,
            self.model_calls,
            self.cpu_millis,
            self.accelerator_millis,
            self.energy_millijoules,
            self.network_bytes,
            self.storage_operations,
        ]
    }

    /// Constructs a vector from a canonical 9-element array.
    #[must_use]
    pub const fn from_array(v: [u64; BUDGET_DIMENSION_COUNT]) -> Self {
        Self {
            latency_ms: v[0],
            tokens: v[1],
            bytes: v[2],
            model_calls: v[3],
            cpu_millis: v[4],
            accelerator_millis: v[5],
            energy_millijoules: v[6],
            network_bytes: v[7],
            storage_operations: v[8],
        }
    }

    /// Returns `true` iff every dimension is zero.
    #[must_use]
    pub const fn is_zero(self) -> bool {
        self.latency_ms == 0
            && self.tokens == 0
            && self.bytes == 0
            && self.model_calls == 0
            && self.cpu_millis == 0
            && self.accelerator_millis == 0
            && self.energy_millijoules == 0
            && self.network_bytes == 0
            && self.storage_operations == 0
    }

    /// Returns `true` iff every dimension of `self` is `<=` the corresponding dimension of `limit`.
    #[must_use]
    pub const fn fits_within(self, limit: Self) -> bool {
        self.latency_ms <= limit.latency_ms
            && self.tokens <= limit.tokens
            && self.bytes <= limit.bytes
            && self.model_calls <= limit.model_calls
            && self.cpu_millis <= limit.cpu_millis
            && self.accelerator_millis <= limit.accelerator_millis
            && self.energy_millijoules <= limit.energy_millijoules
            && self.network_bytes <= limit.network_bytes
            && self.storage_operations <= limit.storage_operations
    }

    /// Component-wise checked addition across all 9 dimensions.
    #[must_use]
    pub fn checked_add(self, rhs: Self) -> Option<Self> {
        let a = self.as_array();
        let b = rhs.as_array();
        let mut out = [0_u64; BUDGET_DIMENSION_COUNT];
        for i in 0..BUDGET_DIMENSION_COUNT {
            out[i] = a[i].checked_add(b[i])?;
        }
        Some(Self::from_array(out))
    }

    /// Component-wise checked subtraction across all 9 dimensions.
    #[must_use]
    pub fn checked_sub(self, rhs: Self) -> Option<Self> {
        let a = self.as_array();
        let b = rhs.as_array();
        let mut out = [0_u64; BUDGET_DIMENSION_COUNT];
        for i in 0..BUDGET_DIMENSION_COUNT {
            out[i] = a[i].checked_sub(b[i])?;
        }
        Some(Self::from_array(out))
    }

    /// Returns the first dimension name where `self > limit`, if any.
    #[must_use]
    pub fn first_exceeding_dimension(self, limit: Self) -> Option<&'static str> {
        let a = self.as_array();
        let b = limit.as_array();
        for i in 0..BUDGET_DIMENSION_COUNT {
            if a[i] > b[i] {
                return Some(BUDGET_DIMENSION_NAMES[i]);
            }
        }
        None
    }
}

impl CanonicalEncode for BudgetDimensions9 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        for v in self.as_array() {
            encoder.u64(v);
        }
    }
}

impl CanonicalDecode for BudgetDimensions9 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let mut out = [0_u64; BUDGET_DIMENSION_COUNT];
        for slot in &mut out {
            *slot = decoder.u64()?;
        }
        Ok(Self::from_array(out))
    }
}

/// Reason a live reservation was released without debiting the session.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum ReservationReleaseReason {
    /// Request failed admission or validation before binding or emitting output.
    PreBindingRefusal = 1,
    /// Caller explicitly cancelled work before committing durable output.
    CancelledBeforeCommit = 2,
    /// Authority or anchor became stale before execution bound.
    StaleBasisBeforeCommit = 3,
}

impl ReservationReleaseReason {
    /// Stable wire tag.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PreBindingRefusal => "pre_binding_refusal",
            Self::CancelledBeforeCommit => "cancelled_before_commit",
            Self::StaleBasisBeforeCommit => "stale_basis_before_commit",
        }
    }

    fn from_u8(v: u8) -> Result<Self, ContractError> {
        match v {
            1 => Ok(Self::PreBindingRefusal),
            2 => Ok(Self::CancelledBeforeCommit),
            3 => Ok(Self::StaleBasisBeforeCommit),
            _ => Err(ContractError::UnknownEntryTag(v)),
        }
    }
}

/// Reason an in-flight reservation transitioned into an explicit indeterminate hold.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum IndeterminateHoldReason {
    /// Output stream/pipe closed mid-reply after commit boundary.
    OutputPipeClosed = 1,
    /// Process crashed or was interrupted between reservation and settlement acknowledgement.
    ProcessInterrupted = 2,
    /// Affine `BudgetReservation` was dropped without calling `settle`, `release`, or `mark_indeterminate`.
    DroppedWithoutTerminalizer = 3,
    /// Caller cancelled after the commit boundary had already been crossed.
    CancelledAfterCommit = 4,
}

impl IndeterminateHoldReason {
    /// Stable wire tag.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OutputPipeClosed => "output_pipe_closed",
            Self::ProcessInterrupted => "process_interrupted",
            Self::DroppedWithoutTerminalizer => "dropped_without_terminalizer",
            Self::CancelledAfterCommit => "cancelled_after_commit",
        }
    }

    fn from_u8(v: u8) -> Result<Self, ContractError> {
        match v {
            1 => Ok(Self::OutputPipeClosed),
            2 => Ok(Self::ProcessInterrupted),
            3 => Ok(Self::DroppedWithoutTerminalizer),
            4 => Ok(Self::CancelledAfterCommit),
            _ => Err(ContractError::UnknownEntryTag(v)),
        }
    }
}

/// Verified reconciliation outcome for a previously indeterminate hold.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum IndeterminateReconcileOutcome {
    /// Independent evidence confirmed the work settled for `actual_cost <= held_amount`.
    ConfirmedSettled = 1,
    /// Independent evidence proved delivery/commit never occurred; held amount returns to `available`.
    ConfirmedNotDelivered = 2,
}

impl IndeterminateReconcileOutcome {
    /// Stable wire tag.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConfirmedSettled => "confirmed_settled",
            Self::ConfirmedNotDelivered => "confirmed_not_delivered",
        }
    }

    fn from_u8(v: u8) -> Result<Self, ContractError> {
        match v {
            1 => Ok(Self::ConfirmedSettled),
            2 => Ok(Self::ConfirmedNotDelivered),
            _ => Err(ContractError::UnknownEntryTag(v)),
        }
    }
}

/// Typed fail-closed errors from the affine double-entry budget monoid.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BudgetLedgerError {
    /// Session or escrow lacks available credit in at least one dimension.
    InsufficientBalance {
        /// First dimension where requested amount exceeded available credit.
        dimension: &'static str,
    },
    /// Algebraic conservation equation `granted + added == available + reserved + settled + indeterminate` failed.
    ConservationViolation {
        /// Exact residuals in dimension order. Allocate this diagnostic only
        /// when conservation fails, keeping ordinary ledger results small.
        residual: Box<[i128; BUDGET_DIMENSION_COUNT]>,
    },
    /// Checked addition/subtraction overflowed.
    ArithmeticOverflow,
    /// Unknown session identity.
    SessionNotFound,
    /// Session was already opened with different grant parameters.
    SessionAlreadyExists,
    /// Session was explicitly cancelled/closed; new spend is forbidden.
    SessionCancelled,
    /// Observed timestamp moved backwards relative to the session's monotonic clock watermark.
    ClockRegression,
    /// Caller supplied an empty or invalid request ID.
    InvalidRequestId,
    /// Caller replayed a `request_id` with a different budget vector or target.
    RequestIdConflict,
    /// Caller replayed a `request_id` that already has a live active reservation.
    ReservationInFlight,
    /// Caller replayed a `request_id` that is currently pinned in an indeterminate hold;
    /// explicit reconciliation is required and uncertain spend is never reclaimed for free.
    IndeterminateReconciliationRequired,
    /// Reservation identifier not found or already terminalized.
    ReservationNotFound,
    /// Actual settlement cost exceeded the reserved ceiling.
    SettlementExceedsReservation,
    /// Escrow sub-grant not found, already reclaimed, or expired.
    EscrowUnavailable,
    /// Escrow sub-grant lease has not expired yet and cannot be reclaimed by another reader.
    EscrowLeaseActive,
    /// Settlement or reconciliation requires non-zero evidence digest.
    MissingEvidence,
    /// Legacy journal lacks conservation evidence and requires explicit renewal.
    LegacyJournalRenewalRequired,
    /// Corrupt journal framing, digest, or encoding.
    CorruptJournal(String),
}

impl BudgetLedgerError {
    /// Stable machine-readable error identity for envelopes and JSONL telemetry.
    #[must_use]
    pub const fn error_id(&self) -> &'static str {
        match self {
            Self::InsufficientBalance { .. } | Self::SettlementExceedsReservation => {
                ERR_AGENT_BUDGET_INSUFFICIENT_001
            }
            Self::ConservationViolation { .. } => ERR_AGENT_BUDGET_CONSERVATION_001,
            Self::ArithmeticOverflow => ERR_AGENT_BUDGET_OVERFLOW_001,
            Self::RequestIdConflict | Self::InvalidRequestId | Self::SessionAlreadyExists => {
                ERR_AGENT_BUDGET_REQUEST_CONFLICT_001
            }
            Self::ReservationInFlight => ERR_AGENT_BUDGET_RESERVATION_INFLIGHT_001,
            Self::IndeterminateReconciliationRequired => ERR_AGENT_BUDGET_INDETERMINATE_001,
            Self::LegacyJournalRenewalRequired => ERR_AGENT_BUDGET_LEGACY_RENEWAL_001,
            Self::ClockRegression
            | Self::CorruptJournal(_)
            | Self::SessionNotFound
            | Self::SessionCancelled
            | Self::ReservationNotFound
            | Self::EscrowUnavailable
            | Self::EscrowLeaseActive
            | Self::MissingEvidence => ERR_AGENT_SESSION_STORE_INVALID_001,
        }
    }
}

impl fmt::Display for BudgetLedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InsufficientBalance { dimension } => {
                write!(
                    f,
                    "{}: insufficient budget in dimension {dimension}",
                    self.error_id()
                )
            }
            Self::ConservationViolation { residual } => {
                write!(
                    f,
                    "{}: conservation residual nonzero: {residual:?}",
                    self.error_id()
                )
            }
            Self::ArithmeticOverflow => {
                write!(f, "{}: budget arithmetic overflow", self.error_id())
            }
            Self::SessionNotFound => {
                write!(f, "{}: session budget account not found", self.error_id())
            }
            Self::SessionAlreadyExists => {
                write!(
                    f,
                    "{}: session budget account already exists",
                    self.error_id()
                )
            }
            Self::SessionCancelled => {
                write!(f, "{}: session budget account cancelled", self.error_id())
            }
            Self::ClockRegression => {
                write!(f, "{}: session budget clock regressed", self.error_id())
            }
            Self::InvalidRequestId => write!(f, "{}: empty or invalid request_id", self.error_id()),
            Self::RequestIdConflict => {
                write!(
                    f,
                    "{}: request_id replayed with conflicting amount",
                    self.error_id()
                )
            }
            Self::ReservationInFlight => {
                write!(
                    f,
                    "{}: request_id already has an active reservation",
                    self.error_id()
                )
            }
            Self::IndeterminateReconciliationRequired => {
                write!(
                    f,
                    "{}: request_id holds an unresolved indeterminate debit; reconcile explicitly",
                    self.error_id()
                )
            }
            Self::ReservationNotFound => {
                write!(
                    f,
                    "{}: reservation not found or already terminalized",
                    self.error_id()
                )
            }
            Self::SettlementExceedsReservation => {
                write!(
                    f,
                    "{}: settlement cost exceeds reserved ceiling",
                    self.error_id()
                )
            }
            Self::EscrowUnavailable => {
                write!(
                    f,
                    "{}: escrow sub-grant unavailable or expired",
                    self.error_id()
                )
            }
            Self::EscrowLeaseActive => {
                write!(
                    f,
                    "{}: escrow sub-grant lease is still active",
                    self.error_id()
                )
            }
            Self::MissingEvidence => {
                write!(
                    f,
                    "{}: reconciliation requires non-zero evidence digest",
                    self.error_id()
                )
            }
            Self::LegacyJournalRenewalRequired => {
                write!(
                    f,
                    "{}: legacy budget journal requires explicit renewal",
                    self.error_id()
                )
            }
            Self::CorruptJournal(detail) => {
                write!(f, "{}: corrupt budget journal: {detail}", self.error_id())
            }
        }
    }
}

impl std::error::Error for BudgetLedgerError {}

/// Conserved point-in-time account snapshot for one session grant epoch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BudgetAccountSnapshot {
    /// Owning session identifier.
    pub session_id: SessionId,
    /// Monotonic grant epoch.
    pub grant_epoch: u64,
    /// Initial authorized session grant `G(d, e)`.
    pub granted: BudgetDimensions9,
    /// Explicit additive top-ups `Δ+(d, e)`.
    pub added: BudgetDimensions9,
    /// Durably settled cumulative debits `Σ c_j(d, e)`.
    pub settled: BudgetDimensions9,
    /// Live reservations plus active unspent escrow sub-grants `Σ r_k(d, e)`.
    pub reserved: BudgetDimensions9,
    /// Unreconciled indeterminate holds `Σ u_m(d, e)`.
    pub indeterminate: BudgetDimensions9,
    /// Immediately spendable credit `A(d, e)`.
    pub available: BudgetDimensions9,
    /// Number of currently active in-flight reservations.
    pub active_reservation_count: usize,
    /// Number of currently active unspent escrow sub-grants.
    pub active_escrow_count: usize,
    /// Number of unreconciled indeterminate holds.
    pub indeterminate_hold_count: usize,
    /// Whether the session has been explicitly cancelled.
    pub cancelled: bool,
    /// Monotonic last observed clock timestamp for this session.
    pub last_observed_at: TimestampNs,
}

impl BudgetAccountSnapshot {
    /// Computes the exact algebraic conservation residual for all 9 dimensions:
    /// `(granted + added) - (available + reserved + settled + indeterminate)`.
    /// Every valid account satisfies `conservation_residual() == [0; 9]`.
    #[must_use]
    pub fn conservation_residual(&self) -> [i128; BUDGET_DIMENSION_COUNT] {
        let g = self.granted.as_array();
        let a = self.added.as_array();
        let av = self.available.as_array();
        let r = self.reserved.as_array();
        let s = self.settled.as_array();
        let u = self.indeterminate.as_array();
        let mut out = [0_i128; BUDGET_DIMENSION_COUNT];
        for i in 0..BUDGET_DIMENSION_COUNT {
            let lhs = i128::from(g[i]) + i128::from(a[i]);
            let rhs = i128::from(av[i]) + i128::from(r[i]) + i128::from(s[i]) + i128::from(u[i]);
            out[i] = lhs - rhs;
        }
        out
    }

    /// Verifies exact conservation across all 9 dimensions.
    pub fn verify_conservation(&self) -> Result<(), BudgetLedgerError> {
        let residual = self.conservation_residual();
        if residual != [0_i128; BUDGET_DIMENSION_COUNT] {
            return Err(BudgetLedgerError::ConservationViolation {
                residual: Box::new(residual),
            });
        }
        Ok(())
    }

    /// Projects the token dimension into [`SessionTokenLedger`] preserving all 4 buckets.
    pub fn to_session_token_ledger(&self) -> Result<SessionTokenLedger, ContractError> {
        let total_granted = self
            .granted
            .tokens
            .checked_add(self.added.tokens)
            .ok_or(ContractError::BudgetExhausted)?;
        SessionTokenLedger::with_indeterminate(
            total_granted,
            self.settled.tokens,
            self.reserved.tokens,
            self.indeterminate.tokens,
        )
    }

    /// Projects this snapshot into a validated [`ResourceState`] where
    /// `resource_state.available = available + reserved + indeterminate` (total unsettled credit)
    /// and `resource_state.reserved = reserved + indeterminate` (unspendable holds),
    /// ensuring `resource_state.available - resource_state.reserved == self.available` identically.
    pub fn to_resource_state(
        &self,
        pressure: ResourcePressure,
        degraded_dimensions: impl IntoIterator<Item = String>,
    ) -> Result<ResourceState, ContractError> {
        let total_holds = self
            .reserved
            .checked_add(self.indeterminate)
            .ok_or(ContractError::BudgetExhausted)?;
        let unsettled = self
            .available
            .checked_add(total_holds)
            .ok_or(ContractError::BudgetExhausted)?;
        ResourceState::new(
            unsettled.to_budget_vector()?,
            total_holds.to_budget_vector()?,
            pressure,
            degraded_dimensions,
        )
    }

    /// Galaxy-Brain transparency card summarizing the exact conservation equation and current substitution.
    #[must_use]
    pub fn transparency_card(&self, call_reconstruction_cost_tokens: u64) -> String {
        let total_grant = self.granted.tokens.saturating_add(self.added.tokens);
        format!(
            "equation: A(d,e) = G(d,e) + Δ+(d,e) - Σc_j(d,e) - Σr_k(d,e) - Σu_m(d,e); \
             substituted(tokens): available={} = granted({}) + added({}) - settled({}) - reserved({}) - indeterminate({}) \
             [total_grant={}, residual={:?}, call_reconstruction_cost={} (separate from grant)]; \
             assumptions: monotonic fsync double-entry journal with affine #[must_use] reservations and escrow lease TTL; \
             invalidator: torn journal tail or clock regression -> {}",
            self.available.tokens,
            self.granted.tokens,
            self.added.tokens,
            self.settled.tokens,
            self.reserved.tokens,
            self.indeterminate.tokens,
            total_grant,
            self.conservation_residual(),
            call_reconstruction_cost_tokens,
            ERR_AGENT_SESSION_STORE_INVALID_001
        )
    }
}

/// Active in-flight reservation metadata tracked by the ledger.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActiveReservation {
    /// Monotonic reservation identifier within the ledger.
    pub reservation_id: u64,
    /// Caller-supplied idempotency request identifier.
    pub request_id: String,
    /// Optional escrow sub-grant funding this reservation.
    pub escrow_id: Option<u64>,
    /// Reserved 9-dimension ceiling.
    pub amount: BudgetDimensions9,
    /// Lease expiry timestamp.
    pub expires_at: TimestampNs,
    /// Timestamp when reservation was admitted.
    pub created_at: TimestampNs,
}

/// Active bounded-counter CRDT escrow sub-grant (§8.12) assigned to one local reader/surface.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EscrowSubGrant {
    /// Monotonic escrow identifier.
    pub escrow_id: u64,
    /// Logical holder label (e.g. `"reader:cli:pid-123"`).
    pub holder_id: String,
    /// Original sub-grant allocated from global `available`.
    pub allocated: BudgetDimensions9,
    /// Remaining unspent and unreserved balance inside this escrow.
    pub unspent: BudgetDimensions9,
    /// Lease expiry timestamp after which unspent balance may be deterministically reclaimed.
    pub expires_at: TimestampNs,
    /// Creation timestamp.
    pub created_at: TimestampNs,
}

/// Unreconciled indeterminate debit pinned until explicit evidence-backed reconciliation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IndeterminateHold {
    /// Original reservation identifier.
    pub reservation_id: u64,
    /// Caller-supplied request identifier (replaying it refuses free reclaim).
    pub request_id: String,
    /// Held 9-dimension budget amount.
    pub amount: BudgetDimensions9,
    /// Reason the outcome became indeterminate.
    pub reason: IndeterminateHoldReason,
    /// Timestamp when the hold was recorded.
    pub recorded_at: TimestampNs,
}

/// Durable receipt for a finalized settlement (returned on exact `request_id` replay without double-debit).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BudgetSettlementReceipt {
    /// Reservation identifier that was settled.
    pub reservation_id: u64,
    /// Caller-supplied idempotency request identifier.
    pub request_id: String,
    /// Originally reserved ceiling.
    pub reserved_amount: BudgetDimensions9,
    /// Actual settled debit (`<= reserved_amount`).
    pub settled_amount: BudgetDimensions9,
    /// Unused remainder returned to `available` (or escrow).
    pub returned_amount: BudgetDimensions9,
    /// Timestamp when settlement committed.
    pub settled_at: TimestampNs,
    /// Whether this receipt was returned from an idempotent replay of an earlier settlement.
    pub replayed: bool,
}

/// Durable receipt for a pre-binding reservation release.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BudgetReleaseReceipt {
    /// Reservation identifier released.
    pub reservation_id: u64,
    /// Caller-supplied request identifier.
    pub request_id: String,
    /// Full amount returned to `available` (or escrow).
    pub released_amount: BudgetDimensions9,
    /// Release reason.
    pub reason: ReservationReleaseReason,
    /// Timestamp when released.
    pub released_at: TimestampNs,
}

/// Durable receipt for an indeterminate hold transition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IndeterminateHoldReceipt {
    /// Reservation identifier marked indeterminate.
    pub reservation_id: u64,
    /// Caller-supplied request identifier.
    pub request_id: String,
    /// Amount moved from `reserved` to `indeterminate`.
    pub held_amount: BudgetDimensions9,
    /// Reason for indeterminate disposition.
    pub reason: IndeterminateHoldReason,
    /// Timestamp recorded.
    pub recorded_at: TimestampNs,
}

/// Canonical double-entry journal transition folded deterministically across all 9 dimensions.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BudgetJournalRecord {
    /// Opens a new session account with initial grant `amount` at epoch 1.
    Grant {
        /// Session identifier.
        session_id: SessionId,
        /// Grant epoch (>= 1).
        grant_epoch: u64,
        /// Initial authorized grant across all 9 dimensions.
        amount: BudgetDimensions9,
        /// Admitted clock timestamp.
        observed_at: TimestampNs,
    },
    /// Adds explicit authorized budget top-up `amount` under an idempotent `request_id`.
    AddGrant {
        /// Session identifier.
        session_id: SessionId,
        /// Caller-supplied idempotent request ID.
        request_id: String,
        /// Added grant across all 9 dimensions.
        amount: BudgetDimensions9,
        /// Admitted clock timestamp.
        observed_at: TimestampNs,
    },
    /// Allocates a bounded local escrow sub-grant with a monotonic TTL lease.
    AllocateEscrow {
        /// Session identifier.
        session_id: SessionId,
        /// Monotonic escrow ID.
        escrow_id: u64,
        /// Logical holder name.
        holder_id: String,
        /// Sub-grant partitioned from `available`.
        amount: BudgetDimensions9,
        /// Lease expiry timestamp.
        expires_at: TimestampNs,
        /// Admitted clock timestamp.
        observed_at: TimestampNs,
    },
    /// Reclaims only unused unspent balance from an expired escrow sub-grant back to `available`.
    ReclaimExpiredEscrow {
        /// Session identifier.
        session_id: SessionId,
        /// Escrow ID being reclaimed.
        escrow_id: u64,
        /// Exact unspent amount returned to global `available`.
        reclaimed_amount: BudgetDimensions9,
        /// Admitted clock timestamp (`>= escrow.expires_at`).
        observed_at: TimestampNs,
    },
    /// Reserves `amount` for an in-flight operation under a caller-supplied `request_id`.
    Reserve {
        /// Session identifier.
        session_id: SessionId,
        /// Monotonic reservation ID.
        reservation_id: u64,
        /// Caller-supplied request ID.
        request_id: String,
        /// Optional escrow sub-grant funding this reservation (`None` = global journal pool).
        escrow_id: Option<u64>,
        /// Reserved ceiling.
        amount: BudgetDimensions9,
        /// Reservation lease expiry timestamp.
        expires_at: TimestampNs,
        /// Admitted clock timestamp.
        observed_at: TimestampNs,
    },
    /// Settles a live reservation for `actual_cost <= reserved_amount`, returning unused remainder.
    Settle {
        /// Session identifier.
        session_id: SessionId,
        /// Reservation ID.
        reservation_id: u64,
        /// Caller-supplied request ID.
        request_id: String,
        /// Exact settled cost.
        actual_cost: BudgetDimensions9,
        /// Admitted clock timestamp.
        observed_at: TimestampNs,
    },
    /// Releases a live reservation on pre-binding refusal, returning 100% to `available` (or escrow).
    Release {
        /// Session identifier.
        session_id: SessionId,
        /// Reservation ID.
        reservation_id: u64,
        /// Caller-supplied request ID.
        request_id: String,
        /// Reason for release.
        reason: ReservationReleaseReason,
        /// Admitted clock timestamp.
        observed_at: TimestampNs,
    },
    /// Moves a live reservation into an explicit indeterminate hold (never silent free credit).
    MarkIndeterminate {
        /// Session identifier.
        session_id: SessionId,
        /// Reservation ID.
        reservation_id: u64,
        /// Caller-supplied request ID.
        request_id: String,
        /// Reason outcome became indeterminate.
        reason: IndeterminateHoldReason,
        /// Admitted clock timestamp.
        observed_at: TimestampNs,
    },
    /// Reconciles an indeterminate hold with explicit external evidence.
    ReconcileIndeterminate {
        /// Session identifier.
        session_id: SessionId,
        /// Caller-supplied request ID of the indeterminate hold.
        request_id: String,
        /// Verified reconciliation disposition.
        outcome: IndeterminateReconcileOutcome,
        /// Settled cost when `outcome == ConfirmedSettled` (must be `ZERO` for `ConfirmedNotDelivered`).
        actual_cost: BudgetDimensions9,
        /// Digest of external reconciliation evidence.
        evidence_digest: ContentDigest,
        /// Admitted clock timestamp.
        observed_at: TimestampNs,
    },
    /// Explicitly cancels a session; live reservations become indeterminate or must be released,
    /// unused escrows are reclaimed, and future spend is forbidden.
    CancelSession {
        /// Session identifier.
        session_id: SessionId,
        /// Bounded cancellation reason.
        reason: String,
        /// Admitted clock timestamp.
        observed_at: TimestampNs,
    },
}

impl BudgetJournalRecord {
    /// Returns the owning session identifier for this transition.
    #[must_use]
    pub fn session_id(&self) -> &SessionId {
        match self {
            Self::Grant { session_id, .. }
            | Self::AddGrant { session_id, .. }
            | Self::AllocateEscrow { session_id, .. }
            | Self::ReclaimExpiredEscrow { session_id, .. }
            | Self::Reserve { session_id, .. }
            | Self::Settle { session_id, .. }
            | Self::Release { session_id, .. }
            | Self::MarkIndeterminate { session_id, .. }
            | Self::ReconcileIndeterminate { session_id, .. }
            | Self::CancelSession { session_id, .. } => session_id,
        }
    }

    /// Canonical binary serialization independent of serde.
    pub fn encode_bytes(&self) -> Vec<u8> {
        let mut encoder = CanonicalEncoder::new();
        encoder.text(BUDGET_JOURNAL_RECORD_FORMAT_V1);
        match self {
            Self::Grant {
                session_id,
                grant_epoch,
                amount,
                observed_at,
            } => {
                encoder.u8(1);
                encoder.text(session_id.as_str());
                encoder.u64(*grant_epoch);
                amount.encode_canonical(&mut encoder);
                encoder.i128(observed_at.0);
            }
            Self::AddGrant {
                session_id,
                request_id,
                amount,
                observed_at,
            } => {
                encoder.u8(2);
                encoder.text(session_id.as_str());
                encoder.text(request_id);
                amount.encode_canonical(&mut encoder);
                encoder.i128(observed_at.0);
            }
            Self::AllocateEscrow {
                session_id,
                escrow_id,
                holder_id,
                amount,
                expires_at,
                observed_at,
            } => {
                encoder.u8(3);
                encoder.text(session_id.as_str());
                encoder.u64(*escrow_id);
                encoder.text(holder_id);
                amount.encode_canonical(&mut encoder);
                encoder.i128(expires_at.0);
                encoder.i128(observed_at.0);
            }
            Self::ReclaimExpiredEscrow {
                session_id,
                escrow_id,
                reclaimed_amount,
                observed_at,
            } => {
                encoder.u8(4);
                encoder.text(session_id.as_str());
                encoder.u64(*escrow_id);
                reclaimed_amount.encode_canonical(&mut encoder);
                encoder.i128(observed_at.0);
            }
            Self::Reserve {
                session_id,
                reservation_id,
                request_id,
                escrow_id,
                amount,
                expires_at,
                observed_at,
            } => {
                encoder.u8(5);
                encoder.text(session_id.as_str());
                encoder.u64(*reservation_id);
                encoder.text(request_id);
                match escrow_id {
                    Some(id) => {
                        encoder.bool(true);
                        encoder.u64(*id);
                    }
                    None => encoder.bool(false),
                }
                amount.encode_canonical(&mut encoder);
                encoder.i128(expires_at.0);
                encoder.i128(observed_at.0);
            }
            Self::Settle {
                session_id,
                reservation_id,
                request_id,
                actual_cost,
                observed_at,
            } => {
                encoder.u8(6);
                encoder.text(session_id.as_str());
                encoder.u64(*reservation_id);
                encoder.text(request_id);
                actual_cost.encode_canonical(&mut encoder);
                encoder.i128(observed_at.0);
            }
            Self::Release {
                session_id,
                reservation_id,
                request_id,
                reason,
                observed_at,
            } => {
                encoder.u8(7);
                encoder.text(session_id.as_str());
                encoder.u64(*reservation_id);
                encoder.text(request_id);
                encoder.u8(*reason as u8);
                encoder.i128(observed_at.0);
            }
            Self::MarkIndeterminate {
                session_id,
                reservation_id,
                request_id,
                reason,
                observed_at,
            } => {
                encoder.u8(8);
                encoder.text(session_id.as_str());
                encoder.u64(*reservation_id);
                encoder.text(request_id);
                encoder.u8(*reason as u8);
                encoder.i128(observed_at.0);
            }
            Self::ReconcileIndeterminate {
                session_id,
                request_id,
                outcome,
                actual_cost,
                evidence_digest,
                observed_at,
            } => {
                encoder.u8(9);
                encoder.text(session_id.as_str());
                encoder.text(request_id);
                encoder.u8(*outcome as u8);
                actual_cost.encode_canonical(&mut encoder);
                encoder.digest(*evidence_digest);
                encoder.i128(observed_at.0);
            }
            Self::CancelSession {
                session_id,
                reason,
                observed_at,
            } => {
                encoder.u8(10);
                encoder.text(session_id.as_str());
                encoder.text(reason);
                encoder.i128(observed_at.0);
            }
        }
        encoder.finish()
    }

    /// Decodes a canonical binary record fail-closed, rejecting trailing bytes or unknown versions.
    pub fn decode_bytes(bytes: &[u8]) -> Result<Self, ContractError> {
        let mut decoder = CanonicalDecoder::new(bytes);
        let format = decoder.text()?;
        if format != BUDGET_JOURNAL_RECORD_FORMAT_V1 {
            return Err(ContractError::NonCanonicalOrdering);
        }
        let tag = decoder.u8()?;
        let rec = match tag {
            1 => {
                let session_id = SessionId::parse(decoder.text()?)?;
                let grant_epoch = decoder.u64()?;
                let amount = BudgetDimensions9::decode_canonical(&mut decoder)?;
                let observed_at = TimestampNs(decoder.i128()?);
                Self::Grant {
                    session_id,
                    grant_epoch,
                    amount,
                    observed_at,
                }
            }
            2 => {
                let session_id = SessionId::parse(decoder.text()?)?;
                let request_id = decoder.text()?.to_owned();
                let amount = BudgetDimensions9::decode_canonical(&mut decoder)?;
                let observed_at = TimestampNs(decoder.i128()?);
                Self::AddGrant {
                    session_id,
                    request_id,
                    amount,
                    observed_at,
                }
            }
            3 => {
                let session_id = SessionId::parse(decoder.text()?)?;
                let escrow_id = decoder.u64()?;
                let holder_id = decoder.text()?.to_owned();
                let amount = BudgetDimensions9::decode_canonical(&mut decoder)?;
                let expires_at = TimestampNs(decoder.i128()?);
                let observed_at = TimestampNs(decoder.i128()?);
                Self::AllocateEscrow {
                    session_id,
                    escrow_id,
                    holder_id,
                    amount,
                    expires_at,
                    observed_at,
                }
            }
            4 => {
                let session_id = SessionId::parse(decoder.text()?)?;
                let escrow_id = decoder.u64()?;
                let reclaimed_amount = BudgetDimensions9::decode_canonical(&mut decoder)?;
                let observed_at = TimestampNs(decoder.i128()?);
                Self::ReclaimExpiredEscrow {
                    session_id,
                    escrow_id,
                    reclaimed_amount,
                    observed_at,
                }
            }
            5 => {
                let session_id = SessionId::parse(decoder.text()?)?;
                let reservation_id = decoder.u64()?;
                let request_id = decoder.text()?.to_owned();
                let escrow_id = if decoder.bool()? {
                    Some(decoder.u64()?)
                } else {
                    None
                };
                let amount = BudgetDimensions9::decode_canonical(&mut decoder)?;
                let expires_at = TimestampNs(decoder.i128()?);
                let observed_at = TimestampNs(decoder.i128()?);
                Self::Reserve {
                    session_id,
                    reservation_id,
                    request_id,
                    escrow_id,
                    amount,
                    expires_at,
                    observed_at,
                }
            }
            6 => {
                let session_id = SessionId::parse(decoder.text()?)?;
                let reservation_id = decoder.u64()?;
                let request_id = decoder.text()?.to_owned();
                let actual_cost = BudgetDimensions9::decode_canonical(&mut decoder)?;
                let observed_at = TimestampNs(decoder.i128()?);
                Self::Settle {
                    session_id,
                    reservation_id,
                    request_id,
                    actual_cost,
                    observed_at,
                }
            }
            7 => {
                let session_id = SessionId::parse(decoder.text()?)?;
                let reservation_id = decoder.u64()?;
                let request_id = decoder.text()?.to_owned();
                let reason = ReservationReleaseReason::from_u8(decoder.u8()?)?;
                let observed_at = TimestampNs(decoder.i128()?);
                Self::Release {
                    session_id,
                    reservation_id,
                    request_id,
                    reason,
                    observed_at,
                }
            }
            8 => {
                let session_id = SessionId::parse(decoder.text()?)?;
                let reservation_id = decoder.u64()?;
                let request_id = decoder.text()?.to_owned();
                let reason = IndeterminateHoldReason::from_u8(decoder.u8()?)?;
                let observed_at = TimestampNs(decoder.i128()?);
                Self::MarkIndeterminate {
                    session_id,
                    reservation_id,
                    request_id,
                    reason,
                    observed_at,
                }
            }
            9 => {
                let session_id = SessionId::parse(decoder.text()?)?;
                let request_id = decoder.text()?.to_owned();
                let outcome = IndeterminateReconcileOutcome::from_u8(decoder.u8()?)?;
                let actual_cost = BudgetDimensions9::decode_canonical(&mut decoder)?;
                let evidence_digest = decoder.digest()?;
                let observed_at = TimestampNs(decoder.i128()?);
                Self::ReconcileIndeterminate {
                    session_id,
                    request_id,
                    outcome,
                    actual_cost,
                    evidence_digest,
                    observed_at,
                }
            }
            10 => {
                let session_id = SessionId::parse(decoder.text()?)?;
                let reason = decoder.text()?.to_owned();
                let observed_at = TimestampNs(decoder.i128()?);
                Self::CancelSession {
                    session_id,
                    reason,
                    observed_at,
                }
            }
            _ => return Err(ContractError::UnknownEntryTag(tag)),
        };
        decoder.ensure_finished()?;
        Ok(rec)
    }
}

/// Request-ID replay disposition stored inside one session account.
#[derive(Clone, Debug, Eq, PartialEq)]
enum RequestDisposition {
    Reserved {
        reservation_id: u64,
        amount: BudgetDimensions9,
    },
    Settled(BudgetSettlementReceipt),
    Released(BudgetReleaseReceipt),
    Indeterminate(IndeterminateHold),
}

#[derive(Clone, Debug)]
struct SessionBudgetAccount {
    session_id: SessionId,
    grant_epoch: u64,
    granted: BudgetDimensions9,
    added: BudgetDimensions9,
    settled: BudgetDimensions9,
    available: BudgetDimensions9,
    reservations: BTreeMap<u64, ActiveReservation>,
    escrows: BTreeMap<u64, EscrowSubGrant>,
    indeterminate: BTreeMap<String, IndeterminateHold>,
    requests: BTreeMap<String, RequestDisposition>,
    topups: BTreeMap<String, BudgetDimensions9>,
    cancelled: bool,
    last_observed_at: TimestampNs,
}

impl SessionBudgetAccount {
    fn total_reserved(&self) -> Result<BudgetDimensions9, BudgetLedgerError> {
        let mut sum = BudgetDimensions9::ZERO;
        for res in self.reservations.values() {
            sum = sum
                .checked_add(res.amount)
                .ok_or(BudgetLedgerError::ArithmeticOverflow)?;
        }
        for esc in self.escrows.values() {
            sum = sum
                .checked_add(esc.unspent)
                .ok_or(BudgetLedgerError::ArithmeticOverflow)?;
        }
        Ok(sum)
    }

    fn total_indeterminate(&self) -> Result<BudgetDimensions9, BudgetLedgerError> {
        let mut sum = BudgetDimensions9::ZERO;
        for hold in self.indeterminate.values() {
            sum = sum
                .checked_add(hold.amount)
                .ok_or(BudgetLedgerError::ArithmeticOverflow)?;
        }
        Ok(sum)
    }

    fn snapshot(&self) -> Result<BudgetAccountSnapshot, BudgetLedgerError> {
        let snap = BudgetAccountSnapshot {
            session_id: self.session_id.clone(),
            grant_epoch: self.grant_epoch,
            granted: self.granted,
            added: self.added,
            settled: self.settled,
            reserved: self.total_reserved()?,
            indeterminate: self.total_indeterminate()?,
            available: self.available,
            active_reservation_count: self.reservations.len(),
            active_escrow_count: self.escrows.len(),
            indeterminate_hold_count: self.indeterminate.len(),
            cancelled: self.cancelled,
            last_observed_at: self.last_observed_at,
        };
        snap.verify_conservation()?;
        Ok(snap)
    }

    fn check_clock(&mut self, observed_at: TimestampNs) -> Result<(), BudgetLedgerError> {
        if observed_at < self.last_observed_at {
            return Err(BudgetLedgerError::ClockRegression);
        }
        self.last_observed_at = observed_at;
        Ok(())
    }
}

/// Deterministic double-entry budget conservation state machine folded from [`BudgetJournalRecord`]s.
///
/// Enforces exact 9-dimension conservation (`conservation_residual == [0; 9]`), caller `request_id`
/// idempotency (replayed IDs never debit twice or reclaim indeterminate spend for free),
/// bounded-counter escrow sub-grants with TTL crash-reclaim, and explicit reconciliation.
#[derive(Clone, Debug, Default)]
pub struct DoubleEntryBudgetLedger {
    accounts: BTreeMap<SessionId, SessionBudgetAccount>,
    next_reservation_id: u64,
    next_escrow_id: u64,
}

/// Result of attempting to reserve budget under a caller-supplied `request_id`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReserveOutcome {
    /// Fresh reservation was created and must be terminalized via settle, release, or mark_indeterminate.
    Reserved {
        /// Newly admitted reservation metadata.
        reservation: ActiveReservation,
        /// Exact journal record to persist atomically before exposing work.
        record: BudgetJournalRecord,
    },
    /// Exact `request_id` was previously settled; returns the prior receipt with zero second debit!
    AlreadySettled(BudgetSettlementReceipt),
}

impl DoubleEntryBudgetLedger {
    /// Creates an empty ledger.
    #[must_use]
    pub fn new() -> Self {
        Self {
            accounts: BTreeMap::new(),
            next_reservation_id: 1,
            next_escrow_id: 1,
        }
    }

    /// Replays a complete ordered slice of persisted records into a verified state machine.
    pub fn replay(records: &[BudgetJournalRecord]) -> Result<Self, BudgetLedgerError> {
        let mut ledger = Self::new();
        for rec in records {
            ledger.apply_record(rec)?;
        }
        ledger.verify_all_conservation()?;
        Ok(ledger)
    }

    /// Verifies `conservation_residual == [0; 9]` across every tracked session account.
    pub fn verify_all_conservation(&self) -> Result<(), BudgetLedgerError> {
        for account in self.accounts.values() {
            let _ = account.snapshot()?;
        }
        Ok(())
    }

    /// Returns a conserved point-in-time snapshot for `session_id`.
    pub fn snapshot(
        &self,
        session_id: &SessionId,
    ) -> Result<BudgetAccountSnapshot, BudgetLedgerError> {
        let account = self
            .accounts
            .get(session_id)
            .ok_or(BudgetLedgerError::SessionNotFound)?;
        account.snapshot()
    }

    /// Lists all active escrow sub-grants for `session_id`.
    pub fn escrows(
        &self,
        session_id: &SessionId,
    ) -> Result<Vec<EscrowSubGrant>, BudgetLedgerError> {
        let account = self
            .accounts
            .get(session_id)
            .ok_or(BudgetLedgerError::SessionNotFound)?;
        Ok(account.escrows.values().cloned().collect())
    }

    /// Lists all unreconciled indeterminate holds for `session_id`.
    pub fn indeterminate_holds(
        &self,
        session_id: &SessionId,
    ) -> Result<Vec<IndeterminateHold>, BudgetLedgerError> {
        let account = self
            .accounts
            .get(session_id)
            .ok_or(BudgetLedgerError::SessionNotFound)?;
        Ok(account.indeterminate.values().cloned().collect())
    }

    /// Lists all live reservations for `session_id`.
    pub fn active_reservations(
        &self,
        session_id: &SessionId,
    ) -> Result<Vec<ActiveReservation>, BudgetLedgerError> {
        let account = self
            .accounts
            .get(session_id)
            .ok_or(BudgetLedgerError::SessionNotFound)?;
        Ok(account.reservations.values().cloned().collect())
    }

    /// Opens a new session account with initial grant `amount` and returns the record to persist.
    pub fn open_grant(
        &mut self,
        session_id: SessionId,
        amount: BudgetDimensions9,
        observed_at: TimestampNs,
    ) -> Result<BudgetJournalRecord, BudgetLedgerError> {
        if self.accounts.contains_key(&session_id) {
            return Err(BudgetLedgerError::SessionAlreadyExists);
        }
        let rec = BudgetJournalRecord::Grant {
            session_id,
            grant_epoch: 1,
            amount,
            observed_at,
        };
        self.apply_record(&rec)?;
        Ok(rec)
    }

    /// Adds an explicit authorized grant top-up (idempotent on `request_id`).
    pub fn add_grant(
        &mut self,
        session_id: &SessionId,
        request_id: impl Into<String>,
        amount: BudgetDimensions9,
        observed_at: TimestampNs,
    ) -> Result<Option<BudgetJournalRecord>, BudgetLedgerError> {
        let request_id = validate_request_id(request_id.into())?;
        let account = self
            .accounts
            .get(session_id)
            .ok_or(BudgetLedgerError::SessionNotFound)?;
        if let Some(prev) = account.topups.get(&request_id) {
            if *prev == amount {
                return Ok(None);
            }
            return Err(BudgetLedgerError::RequestIdConflict);
        }
        let rec = BudgetJournalRecord::AddGrant {
            session_id: session_id.clone(),
            request_id,
            amount,
            observed_at,
        };
        self.apply_record(&rec)?;
        Ok(Some(rec))
    }

    /// Allocates a bounded local escrow sub-grant with lease expiry `now + ttl_ns`.
    pub fn allocate_escrow(
        &mut self,
        session_id: &SessionId,
        holder_id: impl Into<String>,
        amount: BudgetDimensions9,
        ttl_ns: i128,
        observed_at: TimestampNs,
    ) -> Result<(EscrowSubGrant, BudgetJournalRecord), BudgetLedgerError> {
        if ttl_ns <= 0 {
            return Err(BudgetLedgerError::EscrowUnavailable);
        }
        let expires_at = TimestampNs(
            observed_at
                .0
                .checked_add(ttl_ns)
                .ok_or(BudgetLedgerError::ArithmeticOverflow)?,
        );
        let escrow_id = self.next_escrow_id;
        let rec = BudgetJournalRecord::AllocateEscrow {
            session_id: session_id.clone(),
            escrow_id,
            holder_id: holder_id.into(),
            amount,
            expires_at,
            observed_at,
        };
        self.apply_record(&rec)?;
        let esc = self
            .accounts
            .get(session_id)
            .and_then(|a| a.escrows.get(&escrow_id))
            .cloned()
            .ok_or(BudgetLedgerError::EscrowUnavailable)?;
        Ok((esc, rec))
    }

    /// Reclaims unused unspent credit from all escrows whose lease expired at or before `now`.
    /// Never reclaims indeterminate holds or active in-flight reservations.
    pub fn reclaim_expired_escrows(
        &mut self,
        session_id: &SessionId,
        now: TimestampNs,
    ) -> Result<Vec<BudgetJournalRecord>, BudgetLedgerError> {
        let expired: Vec<(u64, BudgetDimensions9)> = {
            let account = self
                .accounts
                .get(session_id)
                .ok_or(BudgetLedgerError::SessionNotFound)?;
            if now < account.last_observed_at {
                return Err(BudgetLedgerError::ClockRegression);
            }
            account
                .escrows
                .values()
                .filter(|e| e.expires_at <= now)
                .map(|e| (e.escrow_id, e.unspent))
                .collect()
        };
        let mut records = Vec::with_capacity(expired.len());
        for (escrow_id, reclaimed_amount) in expired {
            let rec = BudgetJournalRecord::ReclaimExpiredEscrow {
                session_id: session_id.clone(),
                escrow_id,
                reclaimed_amount,
                observed_at: now,
            };
            self.apply_record(&rec)?;
            records.push(rec);
        }
        Ok(records)
    }

    /// Attempts to reserve `amount` under `request_id` (optionally from a live escrow sub-grant,
    /// falling back to the global pool when `escrow_id` is `None`).
    pub fn reserve(
        &mut self,
        session_id: &SessionId,
        request_id: impl Into<String>,
        amount: BudgetDimensions9,
        escrow_id: Option<u64>,
        ttl_ns: i128,
        observed_at: TimestampNs,
    ) -> Result<ReserveOutcome, BudgetLedgerError> {
        let request_id = validate_request_id(request_id.into())?;
        let account = self
            .accounts
            .get(session_id)
            .ok_or(BudgetLedgerError::SessionNotFound)?;
        if observed_at < account.last_observed_at {
            return Err(BudgetLedgerError::ClockRegression);
        }
        // Check idempotent request_id table BEFORE checking balance or cancellation so a replayed
        // settled receipt returns idempotently and an indeterminate hold NEVER reclaims for free.
        if let Some(prev) = account.requests.get(&request_id) {
            return match prev {
                RequestDisposition::Settled(receipt) => {
                    if receipt.reserved_amount != amount {
                        return Err(BudgetLedgerError::RequestIdConflict);
                    }
                    let mut replayed = receipt.clone();
                    replayed.replayed = true;
                    Ok(ReserveOutcome::AlreadySettled(replayed))
                }
                RequestDisposition::Indeterminate(_) => {
                    Err(BudgetLedgerError::IndeterminateReconciliationRequired)
                }
                RequestDisposition::Reserved { .. } => Err(BudgetLedgerError::ReservationInFlight),
                RequestDisposition::Released(_) => Err(BudgetLedgerError::RequestIdConflict),
            };
        }
        if account.cancelled {
            return Err(BudgetLedgerError::SessionCancelled);
        }
        let expires_at = TimestampNs(
            observed_at
                .0
                .checked_add(ttl_ns.max(0))
                .ok_or(BudgetLedgerError::ArithmeticOverflow)?,
        );
        let reservation_id = self.next_reservation_id;
        let rec = BudgetJournalRecord::Reserve {
            session_id: session_id.clone(),
            reservation_id,
            request_id,
            escrow_id,
            amount,
            expires_at,
            observed_at,
        };
        self.apply_record(&rec)?;
        let reservation = self
            .accounts
            .get(session_id)
            .and_then(|a| a.reservations.get(&reservation_id))
            .cloned()
            .ok_or(BudgetLedgerError::ReservationNotFound)?;
        Ok(ReserveOutcome::Reserved {
            reservation,
            record: rec,
        })
    }

    /// Settles an active reservation for `actual_cost <= reserved_amount`.
    pub fn settle(
        &mut self,
        session_id: &SessionId,
        reservation_id: u64,
        actual_cost: BudgetDimensions9,
        observed_at: TimestampNs,
    ) -> Result<(BudgetSettlementReceipt, BudgetJournalRecord), BudgetLedgerError> {
        let request_id = {
            let account = self
                .accounts
                .get(session_id)
                .ok_or(BudgetLedgerError::SessionNotFound)?;
            account
                .reservations
                .get(&reservation_id)
                .ok_or(BudgetLedgerError::ReservationNotFound)?
                .request_id
                .clone()
        };
        let rec = BudgetJournalRecord::Settle {
            session_id: session_id.clone(),
            reservation_id,
            request_id: request_id.clone(),
            actual_cost,
            observed_at,
        };
        self.apply_record(&rec)?;
        let receipt = match self
            .accounts
            .get(session_id)
            .and_then(|a| a.requests.get(&request_id))
        {
            Some(RequestDisposition::Settled(r)) => r.clone(),
            _ => return Err(BudgetLedgerError::ReservationNotFound),
        };
        Ok((receipt, rec))
    }

    /// Releases an active reservation on pre-binding refusal, returning 100% of reserved credit.
    pub fn release(
        &mut self,
        session_id: &SessionId,
        reservation_id: u64,
        reason: ReservationReleaseReason,
        observed_at: TimestampNs,
    ) -> Result<(BudgetReleaseReceipt, BudgetJournalRecord), BudgetLedgerError> {
        let request_id = {
            let account = self
                .accounts
                .get(session_id)
                .ok_or(BudgetLedgerError::SessionNotFound)?;
            account
                .reservations
                .get(&reservation_id)
                .ok_or(BudgetLedgerError::ReservationNotFound)?
                .request_id
                .clone()
        };
        let rec = BudgetJournalRecord::Release {
            session_id: session_id.clone(),
            reservation_id,
            request_id: request_id.clone(),
            reason,
            observed_at,
        };
        self.apply_record(&rec)?;
        let receipt = match self
            .accounts
            .get(session_id)
            .and_then(|a| a.requests.get(&request_id))
        {
            Some(RequestDisposition::Released(r)) => r.clone(),
            _ => return Err(BudgetLedgerError::ReservationNotFound),
        };
        Ok((receipt, rec))
    }

    /// Moves an active reservation into an explicit indeterminate hold.
    pub fn mark_indeterminate(
        &mut self,
        session_id: &SessionId,
        reservation_id: u64,
        reason: IndeterminateHoldReason,
        observed_at: TimestampNs,
    ) -> Result<(IndeterminateHoldReceipt, BudgetJournalRecord), BudgetLedgerError> {
        let (request_id, held_amount) = {
            let account = self
                .accounts
                .get(session_id)
                .ok_or(BudgetLedgerError::SessionNotFound)?;
            let res = account
                .reservations
                .get(&reservation_id)
                .ok_or(BudgetLedgerError::ReservationNotFound)?;
            (res.request_id.clone(), res.amount)
        };
        let rec = BudgetJournalRecord::MarkIndeterminate {
            session_id: session_id.clone(),
            reservation_id,
            request_id: request_id.clone(),
            reason,
            observed_at,
        };
        self.apply_record(&rec)?;
        Ok((
            IndeterminateHoldReceipt {
                reservation_id,
                request_id,
                held_amount,
                reason,
                recorded_at: observed_at,
            },
            rec,
        ))
    }

    /// Explicitly reconciles an indeterminate hold using verified external evidence.
    pub fn reconcile_indeterminate(
        &mut self,
        session_id: &SessionId,
        request_id: impl Into<String>,
        outcome: IndeterminateReconcileOutcome,
        actual_cost: BudgetDimensions9,
        evidence_digest: ContentDigest,
        observed_at: TimestampNs,
    ) -> Result<BudgetJournalRecord, BudgetLedgerError> {
        let request_id = validate_request_id(request_id.into())?;
        if evidence_digest.bytes() == [0_u8; 32] {
            return Err(BudgetLedgerError::MissingEvidence);
        }
        let rec = BudgetJournalRecord::ReconcileIndeterminate {
            session_id: session_id.clone(),
            request_id,
            outcome,
            actual_cost,
            evidence_digest,
            observed_at,
        };
        self.apply_record(&rec)?;
        Ok(rec)
    }

    /// Explicitly cancels a session: reclaims unused escrows, forbids future spend, and keeps
    /// any indeterminate holds pinned until explicitly reconciled.
    pub fn cancel_session(
        &mut self,
        session_id: &SessionId,
        reason: impl Into<String>,
        observed_at: TimestampNs,
    ) -> Result<BudgetJournalRecord, BudgetLedgerError> {
        let rec = BudgetJournalRecord::CancelSession {
            session_id: session_id.clone(),
            reason: reason.into(),
            observed_at,
        };
        self.apply_record(&rec)?;
        Ok(rec)
    }

    /// Applies one canonical record, enforcing exact conservation before returning.
    pub fn apply_record(&mut self, record: &BudgetJournalRecord) -> Result<(), BudgetLedgerError> {
        match record {
            BudgetJournalRecord::Grant {
                session_id,
                grant_epoch,
                amount,
                observed_at,
            } => {
                if *grant_epoch == 0 {
                    return Err(BudgetLedgerError::CorruptJournal(
                        "grant_epoch must be >= 1".to_owned(),
                    ));
                }
                if self.accounts.contains_key(session_id) {
                    return Err(BudgetLedgerError::SessionAlreadyExists);
                }
                let account = SessionBudgetAccount {
                    session_id: session_id.clone(),
                    grant_epoch: *grant_epoch,
                    granted: *amount,
                    added: BudgetDimensions9::ZERO,
                    settled: BudgetDimensions9::ZERO,
                    available: *amount,
                    reservations: BTreeMap::new(),
                    escrows: BTreeMap::new(),
                    indeterminate: BTreeMap::new(),
                    requests: BTreeMap::new(),
                    topups: BTreeMap::new(),
                    cancelled: false,
                    last_observed_at: *observed_at,
                };
                let _ = account.snapshot()?;
                self.accounts.insert(session_id.clone(), account);
            }
            BudgetJournalRecord::AddGrant {
                session_id,
                request_id,
                amount,
                observed_at,
            } => {
                let account = self
                    .accounts
                    .get_mut(session_id)
                    .ok_or(BudgetLedgerError::SessionNotFound)?;
                account.check_clock(*observed_at)?;
                if account.topups.contains_key(request_id) {
                    return Err(BudgetLedgerError::RequestIdConflict);
                }
                account.added = account
                    .added
                    .checked_add(*amount)
                    .ok_or(BudgetLedgerError::ArithmeticOverflow)?;
                account.available = account
                    .available
                    .checked_add(*amount)
                    .ok_or(BudgetLedgerError::ArithmeticOverflow)?;
                account.topups.insert(request_id.clone(), *amount);
                let _ = account.snapshot()?;
            }
            BudgetJournalRecord::AllocateEscrow {
                session_id,
                escrow_id,
                holder_id,
                amount,
                expires_at,
                observed_at,
            } => {
                let account = self
                    .accounts
                    .get_mut(session_id)
                    .ok_or(BudgetLedgerError::SessionNotFound)?;
                account.check_clock(*observed_at)?;
                if account.cancelled {
                    return Err(BudgetLedgerError::SessionCancelled);
                }
                if *expires_at <= *observed_at || account.escrows.contains_key(escrow_id) {
                    return Err(BudgetLedgerError::EscrowUnavailable);
                }
                if let Some(dim) = amount.first_exceeding_dimension(account.available) {
                    return Err(BudgetLedgerError::InsufficientBalance { dimension: dim });
                }
                account.available = account
                    .available
                    .checked_sub(*amount)
                    .ok_or(BudgetLedgerError::ArithmeticOverflow)?;
                account.escrows.insert(
                    *escrow_id,
                    EscrowSubGrant {
                        escrow_id: *escrow_id,
                        holder_id: holder_id.clone(),
                        allocated: *amount,
                        unspent: *amount,
                        expires_at: *expires_at,
                        created_at: *observed_at,
                    },
                );
                self.next_escrow_id = self.next_escrow_id.max(escrow_id.saturating_add(1));
                let _ = account.snapshot()?;
            }
            BudgetJournalRecord::ReclaimExpiredEscrow {
                session_id,
                escrow_id,
                reclaimed_amount,
                observed_at,
            } => {
                let account = self
                    .accounts
                    .get_mut(session_id)
                    .ok_or(BudgetLedgerError::SessionNotFound)?;
                account.check_clock(*observed_at)?;
                let esc = account
                    .escrows
                    .get(escrow_id)
                    .ok_or(BudgetLedgerError::EscrowUnavailable)?;
                if *observed_at < esc.expires_at {
                    return Err(BudgetLedgerError::EscrowLeaseActive);
                }
                if esc.unspent != *reclaimed_amount {
                    return Err(BudgetLedgerError::CorruptJournal(
                        "reclaimed escrow amount disagrees with unspent escrow balance".to_owned(),
                    ));
                }
                account.escrows.remove(escrow_id);
                account.available = account
                    .available
                    .checked_add(*reclaimed_amount)
                    .ok_or(BudgetLedgerError::ArithmeticOverflow)?;
                let _ = account.snapshot()?;
            }
            BudgetJournalRecord::Reserve {
                session_id,
                reservation_id,
                request_id,
                escrow_id,
                amount,
                expires_at,
                observed_at,
            } => {
                let account = self
                    .accounts
                    .get_mut(session_id)
                    .ok_or(BudgetLedgerError::SessionNotFound)?;
                account.check_clock(*observed_at)?;
                if account.cancelled {
                    return Err(BudgetLedgerError::SessionCancelled);
                }
                if account.requests.contains_key(request_id)
                    || account.reservations.contains_key(reservation_id)
                {
                    return Err(BudgetLedgerError::RequestIdConflict);
                }
                if let Some(eid) = escrow_id {
                    let esc = account
                        .escrows
                        .get_mut(eid)
                        .ok_or(BudgetLedgerError::EscrowUnavailable)?;
                    if *observed_at >= esc.expires_at {
                        return Err(BudgetLedgerError::EscrowUnavailable);
                    }
                    if let Some(dim) = amount.first_exceeding_dimension(esc.unspent) {
                        return Err(BudgetLedgerError::InsufficientBalance { dimension: dim });
                    }
                    esc.unspent = esc
                        .unspent
                        .checked_sub(*amount)
                        .ok_or(BudgetLedgerError::ArithmeticOverflow)?;
                } else {
                    if let Some(dim) = amount.first_exceeding_dimension(account.available) {
                        return Err(BudgetLedgerError::InsufficientBalance { dimension: dim });
                    }
                    account.available = account
                        .available
                        .checked_sub(*amount)
                        .ok_or(BudgetLedgerError::ArithmeticOverflow)?;
                }
                account.reservations.insert(
                    *reservation_id,
                    ActiveReservation {
                        reservation_id: *reservation_id,
                        request_id: request_id.clone(),
                        escrow_id: *escrow_id,
                        amount: *amount,
                        expires_at: *expires_at,
                        created_at: *observed_at,
                    },
                );
                account.requests.insert(
                    request_id.clone(),
                    RequestDisposition::Reserved {
                        reservation_id: *reservation_id,
                        amount: *amount,
                    },
                );
                self.next_reservation_id = self
                    .next_reservation_id
                    .max(reservation_id.saturating_add(1));
                let _ = account.snapshot()?;
            }
            BudgetJournalRecord::Settle {
                session_id,
                reservation_id,
                request_id,
                actual_cost,
                observed_at,
            } => {
                let account = self
                    .accounts
                    .get_mut(session_id)
                    .ok_or(BudgetLedgerError::SessionNotFound)?;
                account.check_clock(*observed_at)?;
                let res = account
                    .reservations
                    .get(reservation_id)
                    .ok_or(BudgetLedgerError::ReservationNotFound)?
                    .clone();
                if res.request_id != *request_id {
                    return Err(BudgetLedgerError::RequestIdConflict);
                }
                if !actual_cost.fits_within(res.amount) {
                    return Err(BudgetLedgerError::SettlementExceedsReservation);
                }
                let returned = res
                    .amount
                    .checked_sub(*actual_cost)
                    .ok_or(BudgetLedgerError::ArithmeticOverflow)?;
                account.reservations.remove(reservation_id);
                account.settled = account
                    .settled
                    .checked_add(*actual_cost)
                    .ok_or(BudgetLedgerError::ArithmeticOverflow)?;
                if let Some(eid) = res.escrow_id
                    && let Some(esc) = account.escrows.get_mut(&eid)
                    && *observed_at < esc.expires_at
                {
                    esc.unspent = esc
                        .unspent
                        .checked_add(returned)
                        .ok_or(BudgetLedgerError::ArithmeticOverflow)?;
                } else {
                    account.available = account
                        .available
                        .checked_add(returned)
                        .ok_or(BudgetLedgerError::ArithmeticOverflow)?;
                }
                account.requests.insert(
                    request_id.clone(),
                    RequestDisposition::Settled(BudgetSettlementReceipt {
                        reservation_id: *reservation_id,
                        request_id: request_id.clone(),
                        reserved_amount: res.amount,
                        settled_amount: *actual_cost,
                        returned_amount: returned,
                        settled_at: *observed_at,
                        replayed: false,
                    }),
                );
                let _ = account.snapshot()?;
            }
            BudgetJournalRecord::Release {
                session_id,
                reservation_id,
                request_id,
                reason,
                observed_at,
            } => {
                let account = self
                    .accounts
                    .get_mut(session_id)
                    .ok_or(BudgetLedgerError::SessionNotFound)?;
                account.check_clock(*observed_at)?;
                let res = account
                    .reservations
                    .get(reservation_id)
                    .ok_or(BudgetLedgerError::ReservationNotFound)?
                    .clone();
                if res.request_id != *request_id {
                    return Err(BudgetLedgerError::RequestIdConflict);
                }
                account.reservations.remove(reservation_id);
                if let Some(eid) = res.escrow_id
                    && let Some(esc) = account.escrows.get_mut(&eid)
                    && *observed_at < esc.expires_at
                {
                    esc.unspent = esc
                        .unspent
                        .checked_add(res.amount)
                        .ok_or(BudgetLedgerError::ArithmeticOverflow)?;
                } else {
                    account.available = account
                        .available
                        .checked_add(res.amount)
                        .ok_or(BudgetLedgerError::ArithmeticOverflow)?;
                }
                account.requests.insert(
                    request_id.clone(),
                    RequestDisposition::Released(BudgetReleaseReceipt {
                        reservation_id: *reservation_id,
                        request_id: request_id.clone(),
                        released_amount: res.amount,
                        reason: *reason,
                        released_at: *observed_at,
                    }),
                );
                let _ = account.snapshot()?;
            }
            BudgetJournalRecord::MarkIndeterminate {
                session_id,
                reservation_id,
                request_id,
                reason,
                observed_at,
            } => {
                let account = self
                    .accounts
                    .get_mut(session_id)
                    .ok_or(BudgetLedgerError::SessionNotFound)?;
                account.check_clock(*observed_at)?;
                let res = account
                    .reservations
                    .get(reservation_id)
                    .ok_or(BudgetLedgerError::ReservationNotFound)?
                    .clone();
                if res.request_id != *request_id {
                    return Err(BudgetLedgerError::RequestIdConflict);
                }
                account.reservations.remove(reservation_id);
                let hold = IndeterminateHold {
                    reservation_id: *reservation_id,
                    request_id: request_id.clone(),
                    amount: res.amount,
                    reason: *reason,
                    recorded_at: *observed_at,
                };
                account
                    .indeterminate
                    .insert(request_id.clone(), hold.clone());
                account
                    .requests
                    .insert(request_id.clone(), RequestDisposition::Indeterminate(hold));
                let _ = account.snapshot()?;
            }
            BudgetJournalRecord::ReconcileIndeterminate {
                session_id,
                request_id,
                outcome,
                actual_cost,
                evidence_digest,
                observed_at,
            } => {
                if evidence_digest.bytes() == [0_u8; 32] {
                    return Err(BudgetLedgerError::MissingEvidence);
                }
                let account = self
                    .accounts
                    .get_mut(session_id)
                    .ok_or(BudgetLedgerError::SessionNotFound)?;
                account.check_clock(*observed_at)?;
                let hold = account
                    .indeterminate
                    .get(request_id)
                    .ok_or(BudgetLedgerError::ReservationNotFound)?
                    .clone();
                match outcome {
                    IndeterminateReconcileOutcome::ConfirmedSettled => {
                        if !actual_cost.fits_within(hold.amount) {
                            return Err(BudgetLedgerError::SettlementExceedsReservation);
                        }
                        let returned = hold
                            .amount
                            .checked_sub(*actual_cost)
                            .ok_or(BudgetLedgerError::ArithmeticOverflow)?;
                        account.indeterminate.remove(request_id);
                        account.settled = account
                            .settled
                            .checked_add(*actual_cost)
                            .ok_or(BudgetLedgerError::ArithmeticOverflow)?;
                        account.available = account
                            .available
                            .checked_add(returned)
                            .ok_or(BudgetLedgerError::ArithmeticOverflow)?;
                        account.requests.insert(
                            request_id.clone(),
                            RequestDisposition::Settled(BudgetSettlementReceipt {
                                reservation_id: hold.reservation_id,
                                request_id: request_id.clone(),
                                reserved_amount: hold.amount,
                                settled_amount: *actual_cost,
                                returned_amount: returned,
                                settled_at: *observed_at,
                                replayed: false,
                            }),
                        );
                    }
                    IndeterminateReconcileOutcome::ConfirmedNotDelivered => {
                        if !actual_cost.is_zero() {
                            return Err(BudgetLedgerError::RequestIdConflict);
                        }
                        account.indeterminate.remove(request_id);
                        account.available = account
                            .available
                            .checked_add(hold.amount)
                            .ok_or(BudgetLedgerError::ArithmeticOverflow)?;
                        account.requests.insert(
                            request_id.clone(),
                            RequestDisposition::Released(BudgetReleaseReceipt {
                                reservation_id: hold.reservation_id,
                                request_id: request_id.clone(),
                                released_amount: hold.amount,
                                reason: ReservationReleaseReason::CancelledBeforeCommit,
                                released_at: *observed_at,
                            }),
                        );
                    }
                }
                let _ = account.snapshot()?;
            }
            BudgetJournalRecord::CancelSession {
                session_id,
                reason: _,
                observed_at,
            } => {
                let account = self
                    .accounts
                    .get_mut(session_id)
                    .ok_or(BudgetLedgerError::SessionNotFound)?;
                account.check_clock(*observed_at)?;
                account.cancelled = true;
                // Reclaim all unused unspent escrow credit back to `available`.
                let mut reclaimed = BudgetDimensions9::ZERO;
                for esc in account.escrows.values() {
                    reclaimed = reclaimed
                        .checked_add(esc.unspent)
                        .ok_or(BudgetLedgerError::ArithmeticOverflow)?;
                }
                account.escrows.clear();
                account.available = account
                    .available
                    .checked_add(reclaimed)
                    .ok_or(BudgetLedgerError::ArithmeticOverflow)?;
                // Convert any still-active reservations into explicit indeterminate holds rather
                // than silently refunding work that may have crossed a commit boundary.
                let active_ids: BTreeSet<u64> = account.reservations.keys().copied().collect();
                for rid in active_ids {
                    if let Some(res) = account.reservations.remove(&rid) {
                        let hold = IndeterminateHold {
                            reservation_id: res.reservation_id,
                            request_id: res.request_id.clone(),
                            amount: res.amount,
                            reason: IndeterminateHoldReason::CancelledAfterCommit,
                            recorded_at: *observed_at,
                        };
                        account
                            .indeterminate
                            .insert(res.request_id.clone(), hold.clone());
                        account
                            .requests
                            .insert(res.request_id, RequestDisposition::Indeterminate(hold));
                    }
                }
                let _ = account.snapshot()?;
            }
        }
        Ok(())
    }
}

fn validate_request_id(request_id: String) -> Result<String, BudgetLedgerError> {
    let trimmed = request_id.trim();
    if trimmed.is_empty() || trimmed.len() > 256 || trimmed != request_id {
        return Err(BudgetLedgerError::InvalidRequestId);
    }
    Ok(request_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sid(label: &str) -> Result<SessionId, ContractError> {
        SessionId::parse(label)
    }

    #[test]
    fn conservation_error_retains_full_signed_residual_without_inflating_every_result()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut ledger = DoubleEntryBudgetLedger::new();
        let session = sid("sess:conservation")?;
        let grant = BudgetDimensions9::from_array([u64::MAX, 0, 3, 0, 5, 0, 7, 0, 9]);
        ledger.open_grant(session.clone(), grant, TimestampNs(100))?;
        let mut snapshot = ledger.snapshot(&session)?;
        snapshot.verify_conservation()?;

        // Damage only the copy. The first residual exceeds even an unsigned u64.
        snapshot.added.latency_ms = u64::MAX;
        snapshot.available = BudgetDimensions9::from_array([0, 2, 0, 4, 0, 6, 0, 8, 0]);
        let expected = [2 * i128::from(u64::MAX), -2, 3, -4, 5, -6, 7, -8, 9];
        let Err(error) = snapshot.verify_conservation() else {
            return Err("accepted an unbalanced snapshot".into());
        };
        let BudgetLedgerError::ConservationViolation { residual } = &error else {
            return Err("expected conservation failure".into());
        };
        assert_eq!(residual.as_slice(), expected.as_slice());
        assert_eq!(error.error_id(), ERR_AGENT_BUDGET_CONSERVATION_001);
        assert_eq!(
            error.to_string(),
            format!(
                "{ERR_AGENT_BUDGET_CONSERVATION_001}: conservation residual nonzero: {expected:?}"
            )
        );
        assert!(std::mem::size_of_val(&error) < std::mem::size_of_val(&expected));
        ledger.snapshot(&session)?.verify_conservation()?;
        Ok(())
    }

    #[test]
    fn nine_dimension_conservation_round_trips_and_forbids_double_debit()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut ledger = DoubleEntryBudgetLedger::new();
        let s = sid("sess:rc90:core")?;
        let grant = BudgetDimensions9 {
            latency_ms: 5_000,
            tokens: 800,
            bytes: 65_536,
            model_calls: 10,
            cpu_millis: 2_000,
            accelerator_millis: 1_000,
            energy_millijoules: 50_000,
            network_bytes: 16_384,
            storage_operations: 100,
        };
        let r0 = ledger.open_grant(s.clone(), grant, TimestampNs(100))?;
        assert_eq!(BudgetJournalRecord::decode_bytes(&r0.encode_bytes())?, r0);

        let cost = BudgetDimensions9 {
            latency_ms: 50,
            tokens: 250,
            bytes: 4_096,
            model_calls: 1,
            cpu_millis: 120,
            accelerator_millis: 0,
            energy_millijoules: 300,
            network_bytes: 512,
            storage_operations: 3,
        };
        let ReserveOutcome::Reserved {
            reservation,
            record: r1,
        } = ledger.reserve(&s, "req:h0:1", cost, None, 1_000, TimestampNs(110))?
        else {
            return Err("expected fresh reservation".into());
        };
        assert_eq!(BudgetJournalRecord::decode_bytes(&r1.encode_bytes())?, r1);

        let mid = ledger.snapshot(&s)?;
        assert_eq!(mid.conservation_residual(), [0; BUDGET_DIMENSION_COUNT]);
        assert_eq!(mid.available.tokens, 550);
        assert_eq!(mid.reserved.tokens, 250);
        let rs = mid.to_resource_state(ResourcePressure::Nominal, Vec::<String>::new())?;
        assert_eq!(rs.available.tokens, 800);
        assert_eq!(rs.reserved.tokens, 250);

        let actual = BudgetDimensions9 {
            tokens: 200,
            ..cost
        };
        let (settled, r2) =
            ledger.settle(&s, reservation.reservation_id, actual, TimestampNs(120))?;
        assert_eq!(settled.returned_amount.tokens, 50);
        assert_eq!(BudgetJournalRecord::decode_bytes(&r2.encode_bytes())?, r2);

        // Replay of the same request_id returns AlreadySettled with zero second debit!
        let replay = ledger.reserve(&s, "req:h0:1", cost, None, 1_000, TimestampNs(130))?;
        assert!(
            matches!(replay, ReserveOutcome::AlreadySettled(r) if r.replayed && r.settled_amount.tokens == 200)
        );

        // Independent replay from canonical bytes reproduces identical 9-dimension snapshot.
        let replayed = DoubleEntryBudgetLedger::replay(&[r0, r1, r2])?;
        assert_eq!(replayed.snapshot(&s)?, ledger.snapshot(&s)?);
        assert_eq!(replayed.snapshot(&s)?.available.tokens, 600);
        assert_eq!(replayed.snapshot(&s)?.settled.tokens, 200);
        assert_eq!(
            replayed.snapshot(&s)?.conservation_residual(),
            [0; BUDGET_DIMENSION_COUNT]
        );
        Ok(())
    }

    #[test]
    fn escrow_ttl_reclaims_unused_credit_while_pinning_indeterminate_holds()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut ledger = DoubleEntryBudgetLedger::new();
        let s = sid("sess:rc90:escrow")?;
        let r0 = ledger.open_grant(
            s.clone(),
            BudgetDimensions9::tokens_only(800),
            TimestampNs(10),
        )?;
        let (esc, r1) = ledger.allocate_escrow(
            &s,
            "reader:A",
            BudgetDimensions9::tokens_only(200),
            100,
            TimestampNs(20),
        )?;
        assert_eq!(ledger.snapshot(&s)?.available.tokens, 600);
        assert_eq!(ledger.snapshot(&s)?.reserved.tokens, 200);

        // Reader A reserves 75 from escrow, then crashes / closes pipe -> indeterminate hold!
        let ReserveOutcome::Reserved {
            reservation,
            record: r2,
        } = ledger.reserve(
            &s,
            "req:readerA:1",
            BudgetDimensions9::tokens_only(75),
            Some(esc.escrow_id),
            50,
            TimestampNs(30),
        )?
        else {
            return Err("expected reservation".into());
        };
        let (_hold, r3) = ledger.mark_indeterminate(
            &s,
            reservation.reservation_id,
            IndeterminateHoldReason::OutputPipeClosed,
            TimestampNs(40),
        )?;

        // Replaying request_id refuses free reclaim!
        assert_eq!(
            ledger.reserve(
                &s,
                "req:readerA:1",
                BudgetDimensions9::tokens_only(75),
                None,
                50,
                TimestampNs(50),
            ),
            Err(BudgetLedgerError::IndeterminateReconciliationRequired)
        );

        // Before TTL (t=119): cannot reclaim escrow.
        assert!(
            ledger
                .reclaim_expired_escrows(&s, TimestampNs(119))?
                .is_empty()
        );

        // Past TTL (t=120): unused 125 tokens return to available; 75 indeterminate stays pinned!
        let reclaimed = ledger.reclaim_expired_escrows(&s, TimestampNs(120))?;
        assert_eq!(reclaimed.len(), 1);
        let snap = ledger.snapshot(&s)?;
        assert_eq!(snap.available.tokens, 725);
        assert_eq!(snap.reserved.tokens, 0);
        assert_eq!(snap.indeterminate.tokens, 75);
        assert_eq!(snap.conservation_residual(), [0; BUDGET_DIMENSION_COUNT]);

        // Cold replay matches bit-for-bit.
        let mut all = vec![r0, r1, r2, r3];
        all.extend(reclaimed);
        assert_eq!(DoubleEntryBudgetLedger::replay(&all)?.snapshot(&s)?, snap);
        Ok(())
    }
}
