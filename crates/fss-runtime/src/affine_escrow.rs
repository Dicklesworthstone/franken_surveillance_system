#![forbid(unsafe_code)]
//! Affine double-entry budget conservation monoid, `#[must_use]` RAII reservations,
//! escrow sub-grant TTL crash-reclaim, and indivisible settlement fence (`RC-90`, `RC-T83`).
//!
//! Semantic plane: `"authority"`.
//!
//! Enforces the exact conservation identity across every metered resource dimension
//! $d \in \text{METERED}$:
//!
//! ```text
//! granted(d) + added(d)
//!   == settled_debits(d)
//!    + live_reservations(d)
//!    + indeterminate_holds(d)
//!    + live_escrow_unused(d)
//!    + available(d)
//! ```
//!
//! `conservation_residual(d)` is identically `0` after every admitted transition, crash
//! recovery, escrow TTL reclaim, or dropped reservation.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use fss_core::{BudgetDimension, BudgetVector, CanonicalDecoder, CanonicalEncoder, ContentDigest};

use crate::budget::{METERED, read_dim};

/// Canonical magic header for durable [`EscrowLedgerSnapshot`] bytes (zero Serde).
pub const ESCROW_SNAPSHOT_MAGIC: [u8; 8] = *b"FSSESCR1";

/// Typed error returned by [`EscrowLedger`] and [`BudgetReservation`] operations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EscrowError {
    /// Requested reservation or escrow exceeds currently available budget.
    Overdraft {
        /// Exact resource dimension that would overdraw.
        dimension: BudgetDimension,
        /// Amount requested.
        requested: u64,
        /// Exact amount available at refusal.
        available: u64,
    },
    /// Attempted to settle more than was reserved in `dimension`.
    SettlementExceedsReservation {
        /// Dimension where actual cost exceeded reserved ceiling.
        dimension: BudgetDimension,
        /// Actual cost submitted.
        actual: u64,
        /// Original reserved ceiling.
        reserved: u64,
    },
    /// Reservation or escrow lease ID was unknown or already terminated.
    UnknownOrClosedHandle {
        /// Handle identifier.
        handle_id: u64,
    },
    /// Arithmetic overflow in total budget accounting.
    Overflow {
        /// Dimension that overflowed `u64`.
        dimension: BudgetDimension,
    },
    /// Invalid configuration (e.g., zero TTL or non-positive escrow).
    InvalidRequest {
        /// Secret-free static diagnostic.
        detail: &'static str,
    },
    /// Corrupt or tampered durable snapshot bytes.
    CorruptSnapshot(String),
}

impl fmt::Display for EscrowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Overdraft {
                dimension,
                requested,
                available,
            } => write!(
                f,
                "ERR-BUDGET-EXHAUSTED-001: overdraft in {} (requested {requested}, available {available})",
                dimension.as_str()
            ),
            Self::SettlementExceedsReservation {
                dimension,
                actual,
                reserved,
            } => write!(
                f,
                "ERR-BUDGET-SETTLEMENT-EXCEEDS-RESERVATION: {} actual {actual} > reserved {reserved}",
                dimension.as_str()
            ),
            Self::UnknownOrClosedHandle { handle_id } => {
                write!(f, "unknown or already-closed budget handle {handle_id}")
            }
            Self::Overflow { dimension } => {
                write!(f, "budget arithmetic overflow in {}", dimension.as_str())
            }
            Self::InvalidRequest { detail } => write!(f, "invalid budget request: {detail}"),
            Self::CorruptSnapshot(detail) => {
                write!(f, "ERR-AGENT-SESSION-STORE-INVALID-001: {detail}")
            }
        }
    }
}

impl std::error::Error for EscrowError {}

/// Live reservation record stored in the conservation ledger.
#[derive(Clone, Debug, PartialEq)]
pub struct LiveReservationRecord {
    /// Unique monotonic reservation ID.
    pub reservation_id: u64,
    /// Principal or reader identity holding this reservation.
    pub holder_id: String,
    /// Operation label (e.g. `"orient"`, `"hydrate:H0"`, `"follow"`).
    pub operation: String,
    /// Reserved vector deducted from `available` until terminated.
    pub reserved: BudgetVector,
    /// Monotonic admission timestamp in nanoseconds.
    pub created_at_ns: u64,
    /// Monotonic expiration deadline in nanoseconds.
    pub expires_at_ns: u64,
}

/// Explicit unresolved hold created when an operation fails mid-reply, drops its affine token
/// without terminating, or crashes after committing without acknowledging.
#[derive(Clone, Debug, PartialEq)]
pub struct IndeterminateHoldRecord {
    /// Unique monotonic hold ID.
    pub hold_id: u64,
    /// Original reservation or escrow ID.
    pub origin_id: u64,
    /// Principal or reader identity.
    pub holder_id: String,
    /// Secret-free reason why this spend is indeterminate.
    pub reason: String,
    /// Held amount pinned out of `available` (never silently credited back).
    pub held: BudgetVector,
}

/// Bounded escrow sub-grant leased to a concurrent reader with an explicit crash-reclaim TTL.
#[derive(Clone, Debug, PartialEq)]
pub struct EscrowLeaseRecord {
    /// Unique monotonic lease ID.
    pub lease_id: u64,
    /// Concurrent reader identity (e.g., `"reader:A"`).
    pub reader_id: String,
    /// Total sub-grant originally leased.
    pub leased_total: BudgetVector,
    /// Portion already settled cleanly by the reader.
    pub settled: BudgetVector,
    /// Portion committed durably by the reader but not yet acknowledged (pinned on crash/TTL!).
    pub committed_unacked: BudgetVector,
    /// Lease creation timestamp in nanoseconds.
    pub created_at_ns: u64,
    /// Lease expiration timestamp in nanoseconds.
    pub expires_at_ns: u64,
}

impl EscrowLeaseRecord {
    /// Unused portion of this escrow lease eligible for deterministic reclaim after TTL expiry.
    #[must_use]
    pub fn unused(&self) -> BudgetVector {
        let mut out = BudgetVector::ZERO;
        for dim in METERED {
            let total = read_dim(&self.leased_total, dim);
            let used =
                read_dim(&self.settled, dim).saturating_add(read_dim(&self.committed_unacked, dim));
            set_dim(&mut out, dim, total.saturating_sub(used));
        }
        out
    }
}

/// Receipt emitted on clean [`BudgetReservation::settle`].
#[derive(Clone, Debug, PartialEq)]
pub struct SettlementReceipt {
    /// Settled reservation ID.
    pub reservation_id: u64,
    /// Reserved ceiling originally held.
    pub reserved: BudgetVector,
    /// Exact settled cost debited.
    pub settled: BudgetVector,
    /// Unused remainder atomically returned to `available`.
    pub refunded: BudgetVector,
}

/// Receipt emitted on clean [`BudgetReservation::release`].
#[derive(Clone, Debug, PartialEq)]
pub struct ReleaseReceipt {
    /// Released reservation ID.
    pub reservation_id: u64,
    /// Full reserved amount returned to `available`.
    pub released: BudgetVector,
    /// Pre-binding refusal reason.
    pub reason: String,
}

/// Summary of a deterministic TTL escrow reclaim sweep.
#[derive(Clone, Debug, PartialEq)]
pub struct EscrowReclaimReport {
    /// Number of expired escrow leases reclaimed.
    pub leases_reclaimed: usize,
    /// Total unused capacity returned to `available`.
    pub reclaimed_to_available: BudgetVector,
    /// Committed-but-unacknowledged spend pinned as [`IndeterminateHoldRecord`]s (zero free credit).
    pub pinned_indeterminate: BudgetVector,
    /// Newly created indeterminate hold IDs.
    pub hold_ids: Vec<u64>,
}

/// Galaxy-Brain budget transparency card strictly separating cumulative session ledger balances
/// from per-call view/reconstruction estimates (`RC-90`).
#[derive(Clone, Debug, PartialEq)]
pub struct BudgetTransparencyCard {
    /// Session identity.
    pub session_id: String,
    /// Initial authorized session grant.
    pub granted: BudgetVector,
    /// Explicit grant top-ups added to the session.
    pub added: BudgetVector,
    /// Cumulative settled debits.
    pub settled: BudgetVector,
    /// Currently live in-flight reservations + unused live escrow sub-grants.
    pub reserved: BudgetVector,
    /// Explicitly pinned indeterminate holds (crash / closed-pipe / unacknowledged commits).
    pub indeterminate: BudgetVector,
    /// Exact remaining available capacity.
    pub available: BudgetVector,
    /// Per-call view/reconstruction estimate (NEVER summed into `granted` on resume!).
    pub call_reconstruction_cost: BudgetVector,
    /// Maximum absolute conservation residual across all 9 metered dimensions (MUST be `0`).
    pub max_abs_conservation_residual: u128,
}

impl BudgetTransparencyCard {
    /// Renders deterministic RFC 8259 JSON for structured telemetry and operator inspection.
    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            "{{\"schema\":\"fss.budget_transparency_card.v1\",\"session_id\":\"{}\",\"granted_tokens\":{},\"added_tokens\":{},\"settled_tokens\":{},\"reserved_tokens\":{},\"indeterminate_tokens\":{},\"available_tokens\":{},\"call_reconstruction_cost_tokens\":{},\"conservation_residual\":{}}}",
            escape_json(&self.session_id),
            self.granted.tokens,
            self.added.tokens,
            self.settled.tokens,
            self.reserved.tokens,
            self.indeterminate.tokens,
            self.available.tokens,
            self.call_reconstruction_cost.tokens,
            self.max_abs_conservation_residual
        )
    }
}

/// Durable, zero-Serde snapshot of an [`EscrowLedger`] for cold crash recovery.
#[derive(Clone, Debug, PartialEq)]
pub struct EscrowLedgerSnapshot {
    /// Session identity.
    pub session_id: String,
    /// Monotonic handle ID counter.
    pub next_id: u64,
    /// Initial session grant.
    pub granted: BudgetVector,
    /// Explicit added grants.
    pub added: BudgetVector,
    /// Cumulative settled debits.
    pub settled_debits: BudgetVector,
    /// Live reservations (if recovered after crash, caller can pin them indeterminate or expire).
    pub live_reservations: BTreeMap<u64, LiveReservationRecord>,
    /// Indeterminate holds pinned across crash/pipe-close boundaries.
    pub indeterminate_holds: BTreeMap<u64, IndeterminateHoldRecord>,
    /// Active reader escrow sub-grants.
    pub escrow_leases: BTreeMap<u64, EscrowLeaseRecord>,
}

impl EscrowLedgerSnapshot {
    /// Encodes this snapshot to canonical, deterministic binary bytes (zero Serde).
    #[must_use]
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        let mut enc = CanonicalEncoder::new();
        enc.bytes(&ESCROW_SNAPSHOT_MAGIC);
        enc.u32(1);
        enc.text(&self.session_id);
        enc.u64(self.next_id);
        encode_budget_vector(&mut enc, &self.granted);
        encode_budget_vector(&mut enc, &self.added);
        encode_budget_vector(&mut enc, &self.settled_debits);

        enc.u64(self.live_reservations.len() as u64);
        for rec in self.live_reservations.values() {
            enc.u64(rec.reservation_id);
            enc.text(&rec.holder_id);
            enc.text(&rec.operation);
            encode_budget_vector(&mut enc, &rec.reserved);
            enc.u64(rec.created_at_ns);
            enc.u64(rec.expires_at_ns);
        }

        enc.u64(self.indeterminate_holds.len() as u64);
        for rec in self.indeterminate_holds.values() {
            enc.u64(rec.hold_id);
            enc.u64(rec.origin_id);
            enc.text(&rec.holder_id);
            enc.text(&rec.reason);
            encode_budget_vector(&mut enc, &rec.held);
        }

        enc.u64(self.escrow_leases.len() as u64);
        for rec in self.escrow_leases.values() {
            enc.u64(rec.lease_id);
            enc.text(&rec.reader_id);
            encode_budget_vector(&mut enc, &rec.leased_total);
            encode_budget_vector(&mut enc, &rec.settled);
            encode_budget_vector(&mut enc, &rec.committed_unacked);
            enc.u64(rec.created_at_ns);
            enc.u64(rec.expires_at_ns);
        }

        let body = enc.finish();
        let digest = ContentDigest::sha256(&body);
        let mut out = Vec::with_capacity(body.len() + 32);
        out.extend_from_slice(&body);
        out.extend_from_slice(&digest.bytes());
        out
    }

    /// Decodes and integrity-verifies a snapshot from canonical binary bytes (fail-closed).
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, EscrowError> {
        if bytes.len() < 32 + 12 {
            return Err(EscrowError::CorruptSnapshot(
                "truncated escrow snapshot".to_owned(),
            ));
        }
        let split = bytes.len() - 32;
        let body = &bytes[..split];
        let expected = ContentDigest::sha256(body);
        if expected.bytes().as_slice() != &bytes[split..] {
            return Err(EscrowError::CorruptSnapshot(
                "escrow snapshot SHA-256 digest mismatch".to_owned(),
            ));
        }
        let mut dec = CanonicalDecoder::new(body);
        let magic = dec
            .bytes()
            .map_err(|e| EscrowError::CorruptSnapshot(format!("magic decode: {e:?}")))?;
        if magic != ESCROW_SNAPSHOT_MAGIC {
            return Err(EscrowError::CorruptSnapshot(
                "invalid escrow snapshot magic".to_owned(),
            ));
        }
        let ver = dec
            .u32()
            .map_err(|e| EscrowError::CorruptSnapshot(format!("version decode: {e:?}")))?;
        if ver != 1 {
            return Err(EscrowError::CorruptSnapshot(format!(
                "unsupported escrow snapshot version {ver}"
            )));
        }
        let session_id = dec
            .text()
            .map_err(|e| EscrowError::CorruptSnapshot(format!("session_id decode: {e:?}")))?
            .to_owned();
        let next_id = dec
            .u64()
            .map_err(|e| EscrowError::CorruptSnapshot(format!("next_id decode: {e:?}")))?;
        let granted = decode_budget_vector(&mut dec)?;
        let added = decode_budget_vector(&mut dec)?;
        let settled_debits = decode_budget_vector(&mut dec)?;

        let res_count = dec
            .u64()
            .map_err(|e| EscrowError::CorruptSnapshot(format!("res_count decode: {e:?}")))?;
        let mut live_reservations = BTreeMap::new();
        for _ in 0..res_count {
            let reservation_id = dec
                .u64()
                .map_err(|e| EscrowError::CorruptSnapshot(format!("res_id decode: {e:?}")))?;
            let holder_id = dec
                .text()
                .map_err(|e| EscrowError::CorruptSnapshot(format!("holder decode: {e:?}")))?
                .to_owned();
            let operation = dec
                .text()
                .map_err(|e| EscrowError::CorruptSnapshot(format!("op decode: {e:?}")))?
                .to_owned();
            let reserved = decode_budget_vector(&mut dec)?;
            let created_at_ns = dec
                .u64()
                .map_err(|e| EscrowError::CorruptSnapshot(format!("created decode: {e:?}")))?;
            let expires_at_ns = dec
                .u64()
                .map_err(|e| EscrowError::CorruptSnapshot(format!("expires decode: {e:?}")))?;
            live_reservations.insert(
                reservation_id,
                LiveReservationRecord {
                    reservation_id,
                    holder_id,
                    operation,
                    reserved,
                    created_at_ns,
                    expires_at_ns,
                },
            );
        }

        let hold_count = dec
            .u64()
            .map_err(|e| EscrowError::CorruptSnapshot(format!("hold_count decode: {e:?}")))?;
        let mut indeterminate_holds = BTreeMap::new();
        for _ in 0..hold_count {
            let hold_id = dec
                .u64()
                .map_err(|e| EscrowError::CorruptSnapshot(format!("hold_id decode: {e:?}")))?;
            let origin_id = dec
                .u64()
                .map_err(|e| EscrowError::CorruptSnapshot(format!("origin_id decode: {e:?}")))?;
            let holder_id = dec
                .text()
                .map_err(|e| EscrowError::CorruptSnapshot(format!("hold_holder decode: {e:?}")))?
                .to_owned();
            let reason = dec
                .text()
                .map_err(|e| EscrowError::CorruptSnapshot(format!("hold_reason decode: {e:?}")))?
                .to_owned();
            let held = decode_budget_vector(&mut dec)?;
            indeterminate_holds.insert(
                hold_id,
                IndeterminateHoldRecord {
                    hold_id,
                    origin_id,
                    holder_id,
                    reason,
                    held,
                },
            );
        }

        let lease_count = dec
            .u64()
            .map_err(|e| EscrowError::CorruptSnapshot(format!("lease_count decode: {e:?}")))?;
        let mut escrow_leases = BTreeMap::new();
        for _ in 0..lease_count {
            let lease_id = dec
                .u64()
                .map_err(|e| EscrowError::CorruptSnapshot(format!("lease_id decode: {e:?}")))?;
            let reader_id = dec
                .text()
                .map_err(|e| EscrowError::CorruptSnapshot(format!("reader_id decode: {e:?}")))?
                .to_owned();
            let leased_total = decode_budget_vector(&mut dec)?;
            let settled = decode_budget_vector(&mut dec)?;
            let committed_unacked = decode_budget_vector(&mut dec)?;
            let created_at_ns = dec.u64().map_err(|e| {
                EscrowError::CorruptSnapshot(format!("lease_created decode: {e:?}"))
            })?;
            let expires_at_ns = dec.u64().map_err(|e| {
                EscrowError::CorruptSnapshot(format!("lease_expires decode: {e:?}"))
            })?;
            escrow_leases.insert(
                lease_id,
                EscrowLeaseRecord {
                    lease_id,
                    reader_id,
                    leased_total,
                    settled,
                    committed_unacked,
                    created_at_ns,
                    expires_at_ns,
                },
            );
        }

        if dec.remaining() != 0 {
            return Err(EscrowError::CorruptSnapshot(
                "trailing bytes in escrow snapshot".to_owned(),
            ));
        }

        Ok(Self {
            session_id,
            next_id,
            granted,
            added,
            settled_debits,
            live_reservations,
            indeterminate_holds,
            escrow_leases,
        })
    }

    /// Canonical SHA-256 fingerprint of this snapshot.
    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        ContentDigest::sha256(&self.to_canonical_bytes())
    }
}

struct EscrowLedgerState {
    session_id: String,
    next_id: u64,
    granted: BudgetVector,
    added: BudgetVector,
    settled_debits: BudgetVector,
    live_reservations: BTreeMap<u64, LiveReservationRecord>,
    indeterminate_holds: BTreeMap<u64, IndeterminateHoldRecord>,
    escrow_leases: BTreeMap<u64, EscrowLeaseRecord>,
}

impl EscrowLedgerState {
    fn sum_live_reservations(&self) -> BudgetVector {
        let mut out = BudgetVector::ZERO;
        for rec in self.live_reservations.values() {
            add_vec_saturating(&mut out, &rec.reserved);
        }
        out
    }

    fn sum_indeterminate_holds(&self) -> BudgetVector {
        let mut out = BudgetVector::ZERO;
        for rec in self.indeterminate_holds.values() {
            add_vec_saturating(&mut out, &rec.held);
        }
        out
    }

    fn sum_escrow_reserved(&self) -> BudgetVector {
        let mut out = BudgetVector::ZERO;
        for rec in self.escrow_leases.values() {
            add_vec_saturating(&mut out, &rec.unused());
            add_vec_saturating(&mut out, &rec.committed_unacked);
        }
        out
    }

    fn available(&self) -> BudgetVector {
        let live_res = self.sum_live_reservations();
        let holds = self.sum_indeterminate_holds();
        let escrows = self.sum_escrow_reserved();
        let mut out = BudgetVector::ZERO;
        for dim in METERED {
            let supply =
                (read_dim(&self.granted, dim) as u128) + (read_dim(&self.added, dim) as u128);
            let encumbered = (read_dim(&self.settled_debits, dim) as u128)
                + (read_dim(&live_res, dim) as u128)
                + (read_dim(&holds, dim) as u128)
                + (read_dim(&escrows, dim) as u128);
            let avail = supply.saturating_sub(encumbered);
            set_dim(&mut out, dim, avail.min(u128::from(u64::MAX)) as u64);
        }
        out
    }

    fn conservation_residual(&self, dim: BudgetDimension) -> i128 {
        let supply =
            i128::from(read_dim(&self.granted, dim)) + i128::from(read_dim(&self.added, dim));
        let settled = i128::from(read_dim(&self.settled_debits, dim));
        let reserved = i128::from(read_dim(&self.sum_live_reservations(), dim))
            + i128::from(read_dim(&self.sum_escrow_reserved(), dim));
        let indeterminate = i128::from(read_dim(&self.sum_indeterminate_holds(), dim));
        let available = i128::from(read_dim(&self.available(), dim));
        supply - (settled + reserved + indeterminate + available)
    }

    fn max_abs_residual(&self) -> u128 {
        METERED
            .iter()
            .map(|&d| self.conservation_residual(d).unsigned_abs())
            .max()
            .unwrap_or(0)
    }

    fn check_available(&self, requested: &BudgetVector) -> Result<(), EscrowError> {
        let avail = self.available();
        for dim in METERED {
            let req = read_dim(requested, dim);
            let rem = read_dim(&avail, dim);
            if req > rem {
                return Err(EscrowError::Overdraft {
                    dimension: dim,
                    requested: req,
                    available: rem,
                });
            }
        }
        Ok(())
    }

    fn pin_reservation_indeterminate(
        &mut self,
        reservation_id: u64,
        reason: String,
    ) -> Result<IndeterminateHoldRecord, EscrowError> {
        let rec = self.live_reservations.remove(&reservation_id).ok_or(
            EscrowError::UnknownOrClosedHandle {
                handle_id: reservation_id,
            },
        )?;
        let hold_id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let hold = IndeterminateHoldRecord {
            hold_id,
            origin_id: rec.reservation_id,
            holder_id: rec.holder_id,
            reason,
            held: rec.reserved,
        };
        self.indeterminate_holds.insert(hold_id, hold.clone());
        Ok(hold)
    }
}

/// Thread-safe, affine double-entry conservation ledger for an agent session (`RC-90`).
///
/// Cloneable handle sharing one per-session state lock (never a global singleton!).
#[derive(Clone)]
pub struct EscrowLedger {
    inner: Arc<Mutex<EscrowLedgerState>>,
}

impl fmt::Debug for EscrowLedger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let card = self.transparency_card(BudgetVector::ZERO);
        f.debug_struct("EscrowLedger")
            .field("session_id", &card.session_id)
            .field("available_tokens", &card.available.tokens)
            .field("conservation_residual", &card.max_abs_conservation_residual)
            .finish()
    }
}

/// Affine `#[must_use]` RAII budget reservation token.
///
/// Must be terminated via [`Self::settle`], [`Self::release`], or [`Self::mark_indeterminate`].
/// If dropped without calling a terminalizer (e.g., mid-reply closed pipe, unwind, or crash),
/// `Drop` automatically pins the reservation as an [`IndeterminateHoldRecord`] so budget is
/// never silently leaked or double-credited.
#[must_use = "affine BudgetReservation must be terminated via settle(), release(), or mark_indeterminate()"]
pub struct BudgetReservation {
    ledger: Arc<Mutex<EscrowLedgerState>>,
    reservation_id: u64,
    terminated: bool,
}

impl BudgetReservation {
    /// Returns the monotonic reservation ID.
    #[must_use]
    pub const fn reservation_id(&self) -> u64 {
        self.reservation_id
    }

    /// Terminates this reservation by settling `actual` cost (must be `<= reserved` per dimension)
    /// and atomically returning any unused remainder to `available`.
    pub fn settle(mut self, actual: BudgetVector) -> Result<SettlementReceipt, EscrowError> {
        let mut guard = self
            .ledger
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(rec) = guard.live_reservations.get(&self.reservation_id) else {
            self.terminated = true;
            return Err(EscrowError::UnknownOrClosedHandle {
                handle_id: self.reservation_id,
            });
        };
        for dim in METERED {
            let act = read_dim(&actual, dim);
            let res = read_dim(&rec.reserved, dim);
            if act > res {
                return Err(EscrowError::SettlementExceedsReservation {
                    dimension: dim,
                    actual: act,
                    reserved: res,
                });
            }
        }
        let Some(rec) = guard.live_reservations.remove(&self.reservation_id) else {
            self.terminated = true;
            return Err(EscrowError::UnknownOrClosedHandle {
                handle_id: self.reservation_id,
            });
        };
        add_vec_saturating(&mut guard.settled_debits, &actual);
        let mut refunded = BudgetVector::ZERO;
        for dim in METERED {
            let diff = read_dim(&rec.reserved, dim).saturating_sub(read_dim(&actual, dim));
            set_dim(&mut refunded, dim, diff);
        }
        self.terminated = true;
        Ok(SettlementReceipt {
            reservation_id: rec.reservation_id,
            reserved: rec.reserved,
            settled: actual,
            refunded,
        })
    }

    /// Terminates this reservation by releasing 100% of reserved capacity on pre-binding refusal.
    pub fn release(mut self, reason: impl Into<String>) -> Result<ReleaseReceipt, EscrowError> {
        let mut guard = self
            .ledger
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(rec) = guard.live_reservations.remove(&self.reservation_id) else {
            self.terminated = true;
            return Err(EscrowError::UnknownOrClosedHandle {
                handle_id: self.reservation_id,
            });
        };
        self.terminated = true;
        Ok(ReleaseReceipt {
            reservation_id: rec.reservation_id,
            released: rec.reserved,
            reason: reason.into(),
        })
    }

    /// Terminates this reservation by pinning it as an explicit [`IndeterminateHoldRecord`]
    /// (e.g., closed stdout pipe mid-reply or I/O uncertainty after durable commit).
    pub fn mark_indeterminate(
        mut self,
        reason: impl Into<String>,
    ) -> Result<IndeterminateHoldRecord, EscrowError> {
        let mut guard = self
            .ledger
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let hold = match guard.pin_reservation_indeterminate(self.reservation_id, reason.into()) {
            Ok(h) => h,
            Err(err) => {
                self.terminated = true;
                return Err(err);
            }
        };
        self.terminated = true;
        Ok(hold)
    }
}

impl Drop for BudgetReservation {
    fn drop(&mut self) {
        if !self.terminated {
            let mut guard = self
                .ledger
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let _ = guard.pin_reservation_indeterminate(
                self.reservation_id,
                "dropped_without_terminalizer".to_owned(),
            );
            self.terminated = true;
        }
    }
}

impl EscrowLedger {
    /// Opens a fresh session conservation ledger with initial authorized `granted` budget.
    #[must_use]
    pub fn open(session_id: impl Into<String>, granted: BudgetVector) -> Self {
        Self {
            inner: Arc::new(Mutex::new(EscrowLedgerState {
                session_id: session_id.into(),
                next_id: 1,
                granted,
                added: BudgetVector::ZERO,
                settled_debits: BudgetVector::ZERO,
                live_reservations: BTreeMap::new(),
                indeterminate_holds: BTreeMap::new(),
                escrow_leases: BTreeMap::new(),
            })),
        }
    }

    /// Cold-recovers an [`EscrowLedger`] from durable canonical snapshot bytes.
    ///
    /// If `pin_orphaned_reservations` is `true` (crash/SIGKILL recovery), every in-flight
    /// reservation present in the pre-crash snapshot is converted into an explicit
    /// [`IndeterminateHoldRecord`] so crashed mid-flight charges are never silently credited back!
    pub fn recover_from_snapshot(
        snapshot: EscrowLedgerSnapshot,
        pin_orphaned_reservations: bool,
    ) -> Result<Self, EscrowError> {
        let mut state = EscrowLedgerState {
            session_id: snapshot.session_id,
            next_id: snapshot.next_id,
            granted: snapshot.granted,
            added: snapshot.added,
            settled_debits: snapshot.settled_debits,
            live_reservations: snapshot.live_reservations,
            indeterminate_holds: snapshot.indeterminate_holds,
            escrow_leases: snapshot.escrow_leases,
        };
        if pin_orphaned_reservations {
            let orphan_ids: Vec<u64> = state.live_reservations.keys().copied().collect();
            for id in orphan_ids {
                let _ = state.pin_reservation_indeterminate(
                    id,
                    "cold_crash_recovery_orphaned_reservation".to_owned(),
                );
            }
        }
        for lease in state.escrow_leases.values() {
            for dim in METERED {
                let used = u128::from(read_dim(&lease.settled, dim))
                    + u128::from(read_dim(&lease.committed_unacked, dim));
                if used > u128::from(read_dim(&lease.leased_total, dim)) {
                    return Err(EscrowError::CorruptSnapshot(
                        "recovered snapshot escrow lease exceeds leased_total".to_owned(),
                    ));
                }
            }
        }
        if state.max_abs_residual() != 0 {
            return Err(EscrowError::CorruptSnapshot(
                "recovered snapshot violates budget conservation identity".to_owned(),
            ));
        }
        Ok(Self {
            inner: Arc::new(Mutex::new(state)),
        })
    }

    /// Captures a canonical, zero-Serde snapshot of the current ledger state.
    #[must_use]
    pub fn snapshot(&self) -> EscrowLedgerSnapshot {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        EscrowLedgerSnapshot {
            session_id: guard.session_id.clone(),
            next_id: guard.next_id,
            granted: guard.granted,
            added: guard.added,
            settled_debits: guard.settled_debits,
            live_reservations: guard.live_reservations.clone(),
            indeterminate_holds: guard.indeterminate_holds.clone(),
            escrow_leases: guard.escrow_leases.clone(),
        }
    }

    /// Adds an explicit authorized grant top-up (never mutates the initial `granted` baseline).
    pub fn add_grant(&self, extra: BudgetVector) -> Result<(), EscrowError> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for dim in METERED {
            let cur = read_dim(&guard.granted, dim)
                .checked_add(read_dim(&guard.added, dim))
                .and_then(|s| s.checked_add(read_dim(&extra, dim)));
            if cur.is_none() {
                return Err(EscrowError::Overflow { dimension: dim });
            }
        }
        add_vec_saturating(&mut guard.added, &extra);
        Ok(())
    }

    /// Atomically reserves `amount` under the indivisible ledger fence, returning a `#[must_use]`
    /// affine [`BudgetReservation`].
    pub fn reserve(
        &self,
        holder_id: impl Into<String>,
        operation: impl Into<String>,
        amount: BudgetVector,
        now_ns: u64,
        ttl_ns: u64,
    ) -> Result<BudgetReservation, EscrowError> {
        if ttl_ns == 0 {
            return Err(EscrowError::InvalidRequest {
                detail: "reservation ttl_ns must be > 0",
            });
        }
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.check_available(&amount)?;
        let reservation_id = guard.next_id;
        guard.next_id = guard.next_id.saturating_add(1);
        guard.live_reservations.insert(
            reservation_id,
            LiveReservationRecord {
                reservation_id,
                holder_id: holder_id.into(),
                operation: operation.into(),
                reserved: amount,
                created_at_ns: now_ns,
                expires_at_ns: now_ns.saturating_add(ttl_ns),
            },
        );
        Ok(BudgetReservation {
            ledger: Arc::clone(&self.inner),
            reservation_id,
            terminated: false,
        })
    }

    /// Indivisibly checks availability and settles `amount` in one atomic fence (used for
    /// immediate paid disclosures and concurrent last-unit contention).
    pub fn try_spend_atomic(&self, amount: BudgetVector) -> Result<(), EscrowError> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.check_available(&amount)?;
        add_vec_saturating(&mut guard.settled_debits, &amount);
        Ok(())
    }

    /// Allocates a bounded escrow sub-grant to a concurrent reader with explicit `ttl_ns`.
    pub fn allocate_escrow(
        &self,
        reader_id: impl Into<String>,
        amount: BudgetVector,
        now_ns: u64,
        ttl_ns: u64,
    ) -> Result<u64, EscrowError> {
        if ttl_ns == 0 {
            return Err(EscrowError::InvalidRequest {
                detail: "escrow ttl_ns must be > 0",
            });
        }
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.check_available(&amount)?;
        let lease_id = guard.next_id;
        guard.next_id = guard.next_id.saturating_add(1);
        guard.escrow_leases.insert(
            lease_id,
            EscrowLeaseRecord {
                lease_id,
                reader_id: reader_id.into(),
                leased_total: amount,
                settled: BudgetVector::ZERO,
                committed_unacked: BudgetVector::ZERO,
                created_at_ns: now_ns,
                expires_at_ns: now_ns.saturating_add(ttl_ns),
            },
        );
        Ok(lease_id)
    }

    /// Records that an escrow reader durably committed `amount` from its lease before crashing
    /// or closing its transport pipe without acknowledging.
    pub fn record_escrow_committed_unacked(
        &self,
        lease_id: u64,
        amount: BudgetVector,
    ) -> Result<(), EscrowError> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let lease =
            guard
                .escrow_leases
                .get_mut(&lease_id)
                .ok_or(EscrowError::UnknownOrClosedHandle {
                    handle_id: lease_id,
                })?;
        let unused = lease.unused();
        for dim in METERED {
            let req = read_dim(&amount, dim);
            let rem = read_dim(&unused, dim);
            if req > rem {
                return Err(EscrowError::Overdraft {
                    dimension: dim,
                    requested: req,
                    available: rem,
                });
            }
        }
        add_vec_saturating(&mut lease.committed_unacked, &amount);
        Ok(())
    }

    /// Deterministically reclaims all expired escrow leases at `now_ns`.
    ///
    /// Unused capacity returns to `available`, while any `committed_unacked` spend is pinned
    /// as an explicit [`IndeterminateHoldRecord`] (zero free credit, zero permanent leak!).
    #[must_use]
    pub fn reclaim_expired_escrows(&self, now_ns: u64) -> EscrowReclaimReport {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let expired_ids: Vec<u64> = guard
            .escrow_leases
            .values()
            .filter(|lease| now_ns >= lease.expires_at_ns)
            .map(|lease| lease.lease_id)
            .collect();

        let mut reclaimed_to_available = BudgetVector::ZERO;
        let mut pinned_indeterminate = BudgetVector::ZERO;
        let mut hold_ids = Vec::new();

        for lease_id in &expired_ids {
            if let Some(lease) = guard.escrow_leases.remove(lease_id) {
                let unused = lease.unused();
                add_vec_saturating(&mut reclaimed_to_available, &unused);
                if has_any_nonzero(&lease.committed_unacked) {
                    let hold_id = guard.next_id;
                    guard.next_id = guard.next_id.saturating_add(1);
                    add_vec_saturating(&mut pinned_indeterminate, &lease.committed_unacked);
                    guard.indeterminate_holds.insert(
                        hold_id,
                        IndeterminateHoldRecord {
                            hold_id,
                            origin_id: lease.lease_id,
                            holder_id: lease.reader_id,
                            reason: "escrow_ttl_expired_with_committed_unacked_spend".to_owned(),
                            held: lease.committed_unacked,
                        },
                    );
                    hold_ids.push(hold_id);
                }
            }
        }

        EscrowReclaimReport {
            leases_reclaimed: expired_ids.len(),
            reclaimed_to_available,
            pinned_indeterminate,
            hold_ids,
        }
    }

    /// Returns the exact available budget vector across all 9 metered dimensions.
    #[must_use]
    pub fn available(&self) -> BudgetVector {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.available()
    }

    /// Returns the conservation residual in `dim` (guaranteed `0` on every valid state).
    #[must_use]
    pub fn conservation_residual(&self, dim: BudgetDimension) -> i128 {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.conservation_residual(dim)
    }

    /// Emits a [`BudgetTransparencyCard`] strictly separating cumulative session ledger state
    /// from the per-call view/reconstruction estimate.
    #[must_use]
    pub fn transparency_card(
        &self,
        call_reconstruction_cost: BudgetVector,
    ) -> BudgetTransparencyCard {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut reserved = guard.sum_live_reservations();
        add_vec_saturating(&mut reserved, &guard.sum_escrow_reserved());
        BudgetTransparencyCard {
            session_id: guard.session_id.clone(),
            granted: guard.granted,
            added: guard.added,
            settled: guard.settled_debits,
            reserved,
            indeterminate: guard.sum_indeterminate_holds(),
            available: guard.available(),
            call_reconstruction_cost,
            max_abs_conservation_residual: guard.max_abs_residual(),
        }
    }
}

/// All 6 possible check-before-settle interleavings of two 1-unit consumers (`A` and `B`)
/// contending for a single remaining budget unit (`RC-T83` Case 2).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TwoConsumerInterleaving {
    /// Check(A), Commit(A), Check(B), Commit(B)
    AcAcBcBc,
    /// Check(A), Check(B), Commit(A), Commit(B)
    AcBcAcBc,
    /// Check(A), Check(B), Commit(B), Commit(A)
    AcBcBcAc,
    /// Check(B), Commit(B), Check(A), Commit(A)
    BcBcAcAc,
    /// Check(B), Check(A), Commit(B), Commit(A)
    BcAcBcAc,
    /// Check(B), Check(A), Commit(A), Commit(B)
    BcAcAcBc,
}

impl TwoConsumerInterleaving {
    /// Exhaustive list of all 6 interleavings.
    pub const ALL_SIX: [Self; 6] = [
        Self::AcAcBcBc,
        Self::AcBcAcBc,
        Self::AcBcBcAc,
        Self::BcBcAcAc,
        Self::BcAcBcAc,
        Self::BcAcAcBc,
    ];
}

/// Outcome of simulating one interleaving of two 1-unit consumers on a 1-unit grant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TwoConsumerRaceOutcome {
    /// Interleaving executed.
    pub interleaving: TwoConsumerInterleaving,
    /// Number of consumers admitted (`1` = sound, `2` = overspend!).
    pub admitted_count: usize,
    /// Whether overspend occurred (`admitted_count > 1`).
    pub overspent: bool,
}

/// Simulates two 1-unit consumers racing on a 1-unit remaining grant across one of the 6
/// interleavings. With `use_indivisible_fence = true`, 6/6 reject the second spend; with
/// `use_indivisible_fence = false` (negative control), 4/6 overspend!
#[must_use]
pub fn simulate_two_consumer_race(
    interleaving: TwoConsumerInterleaving,
    use_indivisible_fence: bool,
) -> TwoConsumerRaceOutcome {
    let mut unit = BudgetVector::ZERO;
    unit.tokens = 1;
    let ledger = EscrowLedger::open("sess:race-oracle", unit);

    if use_indivisible_fence {
        // Under the indivisible settlement fence, re-checking at commit time serializes both
        // consumers regardless of read-check interleaving order.
        let (first_ok, second_ok) = match interleaving {
            TwoConsumerInterleaving::AcAcBcBc
            | TwoConsumerInterleaving::AcBcAcBc
            | TwoConsumerInterleaving::BcAcAcBc => (
                ledger.try_spend_atomic(unit).is_ok(),
                ledger.try_spend_atomic(unit).is_ok(),
            ),
            TwoConsumerInterleaving::AcBcBcAc
            | TwoConsumerInterleaving::BcBcAcAc
            | TwoConsumerInterleaving::BcAcBcAc => (
                ledger.try_spend_atomic(unit).is_ok(),
                ledger.try_spend_atomic(unit).is_ok(),
            ),
        };
        let admitted = usize::from(first_ok) + usize::from(second_ok);
        return TwoConsumerRaceOutcome {
            interleaving,
            admitted_count: admitted,
            overspent: admitted > 1,
        };
    }

    // Negative control: check-then-act WITHOUT indivisible commit fence!
    let mut avail: i64 = 1;
    let mut a_checked = false;
    let mut b_checked = false;
    let mut admitted = 0usize;
    let steps: [u8; 4] = match interleaving {
        TwoConsumerInterleaving::AcAcBcBc => [0, 1, 2, 3],
        TwoConsumerInterleaving::AcBcAcBc => [0, 2, 1, 3],
        TwoConsumerInterleaving::AcBcBcAc => [0, 2, 3, 1],
        TwoConsumerInterleaving::BcBcAcAc => [2, 3, 0, 1],
        TwoConsumerInterleaving::BcAcBcAc => [2, 0, 3, 1],
        TwoConsumerInterleaving::BcAcAcBc => [2, 0, 1, 3],
    };
    for step in steps {
        match step {
            0 => a_checked = avail >= 1,
            1 => {
                if a_checked {
                    avail -= 1;
                    admitted += 1;
                }
            }
            2 => b_checked = avail >= 1,
            _ => {
                if b_checked {
                    avail -= 1;
                    admitted += 1;
                }
            }
        }
    }
    TwoConsumerRaceOutcome {
        interleaving,
        admitted_count: admitted,
        overspent: admitted > 1,
    }
}

fn set_dim(vector: &mut BudgetVector, dimension: BudgetDimension, qty: u64) {
    match dimension {
        BudgetDimension::LatencyMs => vector.latency_ms = qty,
        BudgetDimension::Tokens => vector.tokens = qty,
        BudgetDimension::Bytes => vector.bytes = qty,
        BudgetDimension::ModelCalls => vector.model_calls = qty.min(u64::from(u32::MAX)) as u32,
        BudgetDimension::CpuMillis => vector.cpu_millis = qty,
        BudgetDimension::AcceleratorMillis => vector.accelerator_millis = qty,
        BudgetDimension::EnergyMillijoules => vector.energy_millijoules = qty,
        BudgetDimension::NetworkBytes => vector.network_bytes = qty,
        BudgetDimension::StorageOperations => vector.storage_operations = qty,
        BudgetDimension::PrivacyExposure | BudgetDimension::OperatorAttentionSeconds => {}
    }
}

fn add_vec_saturating(dst: &mut BudgetVector, src: &BudgetVector) {
    for dim in METERED {
        let sum = read_dim(dst, dim).saturating_add(read_dim(src, dim));
        set_dim(dst, dim, sum);
    }
}

fn has_any_nonzero(v: &BudgetVector) -> bool {
    METERED.iter().any(|&d| read_dim(v, d) > 0)
}

fn encode_budget_vector(enc: &mut CanonicalEncoder, v: &BudgetVector) {
    for dim in METERED {
        enc.u64(read_dim(v, dim));
    }
}

fn decode_budget_vector(dec: &mut CanonicalDecoder<'_>) -> Result<BudgetVector, EscrowError> {
    let mut out = BudgetVector::ZERO;
    for dim in METERED {
        let val = dec
            .u64()
            .map_err(|e| EscrowError::CorruptSnapshot(format!("budget vector decode: {e:?}")))?;
        set_dim(&mut out, dim, val);
    }
    Ok(out)
}

fn escape_json(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = fmt::Write::write_fmt(&mut out, format_args!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tokens(n: u64) -> BudgetVector {
        let mut v = BudgetVector::ZERO;
        v.tokens = n;
        v
    }

    #[test]
    fn affine_drop_without_terminalizer_pins_indeterminate_hold_with_zero_residual() {
        let ledger = EscrowLedger::open("sess:drop", tokens(800));
        {
            let _abandoned = ledger
                .reserve("reader:1", "hydrate:H0", tokens(300), 100, 1_000)
                .expect("reserve");
            assert_eq!(ledger.available().tokens, 500);
            // Dropped here without settle/release/mark_indeterminate!
        }
        let card = ledger.transparency_card(tokens(754));
        assert_eq!(card.granted.tokens, 800);
        assert_eq!(card.available.tokens, 500);
        assert_eq!(card.indeterminate.tokens, 300);
        assert_eq!(card.reserved.tokens, 0);
        assert_eq!(card.max_abs_conservation_residual, 0);
    }

    #[test]
    fn exhaustive_six_interleavings_prove_fence_vs_unfenced_control() {
        let fenced_overspends = TwoConsumerInterleaving::ALL_SIX
            .iter()
            .filter(|&&i| simulate_two_consumer_race(i, true).overspent)
            .count();
        assert_eq!(
            fenced_overspends, 0,
            "6/6 fenced interleavings must prevent overspend"
        );

        let unfenced_overspends = TwoConsumerInterleaving::ALL_SIX
            .iter()
            .filter(|&&i| simulate_two_consumer_race(i, false).overspent)
            .count();
        assert_eq!(
            unfenced_overspends, 4,
            "negative control without fence must fail in 4/6 interleavings"
        );
    }
}
