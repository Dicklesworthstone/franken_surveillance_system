#![forbid(unsafe_code)]
//! Indivisible durable double-entry budget journal and affine `#[must_use]` [`BudgetReservation`] (`RC-90`).
//!
//! Provides one durable cross-process owner (using OS file locking + `sync_data` + SHA-256
//! hash-chained binary frames, zero serde, zero unsafe code) unifying CLI, MCP, follow, handoff,
//! resume, and concurrent readers over the exact 9-dimension conservation law:
//!
//! ```text
//! granted(d, e) + added(d, e) == available(d, e) + reserved(d, e) + settled(d, e) + indeterminate(d, e)
//! ```

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use fss_core::budget_ledger::{
    ActiveReservation, BudgetAccountSnapshot, BudgetDimensions9, BudgetJournalRecord,
    BudgetLedgerError, BudgetReleaseReceipt, BudgetSettlementReceipt, DoubleEntryBudgetLedger,
    EscrowSubGrant, IndeterminateHold, IndeterminateHoldReason, IndeterminateHoldReceipt,
    IndeterminateReconcileOutcome, ReservationReleaseReason, ReserveOutcome,
};
use fss_core::{ContentDigest, DigestAlgorithm, SessionId, Sha256Hasher, TimestampNs};

/// Magic header for versioned binary budget conservation journals.
pub const BUDGET_JOURNAL_MAGIC: [u8; 8] = *b"FSSBL1\0\0";
/// Current format version.
pub const BUDGET_JOURNAL_VERSION: u32 = 1;
/// Header length in bytes (`magic(8) + version(4) + flags(4)`).
pub const BUDGET_JOURNAL_HEADER_LEN: usize = 16;
/// Frame framing overhead (`payload_len(4) + prev_root(32) + frame_root(32)`).
pub const BUDGET_JOURNAL_FRAME_OVERHEAD: usize = 4 + 32 + 32;
/// Hard ceiling per single canonical record payload (256 KiB).
pub const MAX_BUDGET_RECORD_BYTES: usize = 256 * 1024;
/// Hard ceiling on total journal file size (32 MiB).
pub const MAX_BUDGET_JOURNAL_BYTES: u64 = 32 * 1024 * 1024;

const FRAME_HASH_DOMAIN: &[u8] = b"fss.budget_journal_frame.v1\0";

/// Independent fold result returned by cold verification without mutating the file.
#[derive(Clone, Debug)]
pub struct ColdBudgetFold {
    /// Complete independently folded 9-dimension ledger state.
    pub ledger: DoubleEntryBudgetLedger,
    /// Number of verified canonical frames.
    pub record_count: usize,
    /// Verified file length in bytes.
    pub byte_len: u64,
    /// Exact SHA-256 chain tip digest (`[0; 32]` for an empty initialized journal).
    pub tip_root: ContentDigest,
}

/// Exclusive cross-process durable owner of a budget conservation journal file.
///
/// Cloning this handle shares only the journal/lock paths; every operation acquires the OS
/// exclusive lock on `<path>.lock`, reloads any frames written by sibling processes, validates
/// exact 9-dimension conservation, appends one hash-chained frame + `sync_data`, and unlocks.
#[derive(Clone, Debug)]
pub struct BudgetJournalOwner {
    journal_path: PathBuf,
    lock_path: PathBuf,
}

impl BudgetJournalOwner {
    /// Opens an existing journal or initializes a fresh `FSSBL1` journal atomically under OS lock.
    ///
    /// Legacy journals lacking `FSSBL1` framing are refused fail-closed with
    /// [`BudgetLedgerError::LegacyJournalRenewalRequired`] instead of silent migration.
    pub fn open_or_create(journal_path: impl AsRef<Path>) -> Result<Self, BudgetLedgerError> {
        let journal_path = journal_path.as_ref().to_path_buf();
        let lock_path = lock_path_for(&journal_path);
        if let Some(parent) = journal_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| BudgetLedgerError::CorruptJournal(format!("create parent: {e}")))?;
        }
        let owner = Self {
            journal_path,
            lock_path,
        };
        owner.with_exclusive_lock(|file| {
            let len = file
                .metadata()
                .map_err(|e| BudgetLedgerError::CorruptJournal(format!("metadata: {e}")))?
                .len();
            if len == 0 {
                let mut hdr = [0_u8; BUDGET_JOURNAL_HEADER_LEN];
                hdr[..8].copy_from_slice(&BUDGET_JOURNAL_MAGIC);
                hdr[8..12].copy_from_slice(&BUDGET_JOURNAL_VERSION.to_be_bytes());
                hdr[12..16].copy_from_slice(&0_u32.to_be_bytes());
                file.seek(SeekFrom::Start(0))
                    .map_err(|e| BudgetLedgerError::CorruptJournal(format!("seek header: {e}")))?;
                file.write_all(&hdr)
                    .map_err(|e| BudgetLedgerError::CorruptJournal(format!("write header: {e}")))?;
                file.sync_data()
                    .map_err(|e| BudgetLedgerError::CorruptJournal(format!("sync header: {e}")))?;
                Ok(())
            } else {
                let _ = fold_file(file)?;
                Ok(())
            }
        })?;
        Ok(owner)
    }

    /// Opens an existing journal strictly without creating it (cold recovery / independent reader).
    pub fn open_existing(journal_path: impl AsRef<Path>) -> Result<Self, BudgetLedgerError> {
        let journal_path = journal_path.as_ref().to_path_buf();
        let lock_path = lock_path_for(&journal_path);
        if !journal_path.is_file() {
            return Err(BudgetLedgerError::CorruptJournal(
                "budget journal does not exist".to_owned(),
            ));
        }
        let owner = Self {
            journal_path,
            lock_path,
        };
        owner.with_exclusive_lock(|file| {
            let _ = fold_file(file)?;
            Ok(())
        })?;
        Ok(owner)
    }

    /// Returns the journal file path.
    #[must_use]
    pub fn journal_path(&self) -> &Path {
        &self.journal_path
    }

    /// Independently folds the persisted journal strictly read-only from disk with zero warm cache.
    pub fn cold_fold_read_only(
        journal_path: impl AsRef<Path>,
    ) -> Result<ColdBudgetFold, BudgetLedgerError> {
        let mut file = File::open(journal_path.as_ref())
            .map_err(|e| BudgetLedgerError::CorruptJournal(format!("open read-only: {e}")))?;
        fold_file(&mut file)
    }

    /// Opens a fresh session grant `G(d, 1)` durably.
    pub fn open_grant(
        &self,
        session_id: SessionId,
        amount: BudgetDimensions9,
        observed_at: TimestampNs,
    ) -> Result<BudgetAccountSnapshot, BudgetLedgerError> {
        self.with_exclusive_lock(|file| {
            let mut folded = fold_file(file)?;
            let rec = folded
                .ledger
                .open_grant(session_id.clone(), amount, observed_at)?;
            append_frame(file, &folded.tip_root, &rec)?;
            folded.ledger.snapshot(&session_id)
        })
    }

    /// Adds an explicit authorized top-up `Δ+(d, e)` idempotently under `request_id`.
    pub fn add_grant(
        &self,
        session_id: &SessionId,
        request_id: impl Into<String>,
        amount: BudgetDimensions9,
        observed_at: TimestampNs,
    ) -> Result<BudgetAccountSnapshot, BudgetLedgerError> {
        let req_id = request_id.into();
        self.with_exclusive_lock(|file| {
            let mut folded = fold_file(file)?;
            if let Some(rec) = folded
                .ledger
                .add_grant(session_id, req_id, amount, observed_at)?
            {
                append_frame(file, &folded.tip_root, &rec)?;
            }
            folded.ledger.snapshot(session_id)
        })
    }

    /// Allocates a bounded local escrow sub-grant (§8.12) with monotonic lease TTL.
    pub fn allocate_escrow(
        &self,
        session_id: &SessionId,
        holder_id: impl Into<String>,
        amount: BudgetDimensions9,
        ttl_ns: i128,
        observed_at: TimestampNs,
    ) -> Result<EscrowSubGrant, BudgetLedgerError> {
        let holder = holder_id.into();
        self.with_exclusive_lock(|file| {
            let mut folded = fold_file(file)?;
            let (escrow, rec) =
                folded
                    .ledger
                    .allocate_escrow(session_id, holder, amount, ttl_ns, observed_at)?;
            append_frame(file, &folded.tip_root, &rec)?;
            Ok(escrow)
        })
    }

    /// Deterministically reclaims unused unspent credit from all expired escrows at `now`,
    /// keeping every indeterminate hold pinned until explicitly reconciled.
    pub fn reclaim_expired_escrows(
        &self,
        session_id: &SessionId,
        now: TimestampNs,
    ) -> Result<usize, BudgetLedgerError> {
        self.with_exclusive_lock(|file| {
            let mut folded = fold_file(file)?;
            let records = folded.ledger.reclaim_expired_escrows(session_id, now)?;
            let mut tip = folded.tip_root;
            for rec in &records {
                tip = append_frame(file, &tip, rec)?;
            }
            Ok(records.len())
        })
    }

    /// Atomically reserves `amount` under `request_id` and returns an affine `#[must_use]`
    /// [`BudgetReservation`] guard (or [`ReserveGuardOutcome::AlreadySettled`] on exact replay
    /// without debiting twice!).
    pub fn reserve(
        &self,
        session_id: &SessionId,
        request_id: impl Into<String>,
        amount: BudgetDimensions9,
        escrow_id: Option<u64>,
        ttl_ns: i128,
        observed_at: TimestampNs,
    ) -> Result<ReserveGuardOutcome, BudgetLedgerError> {
        let req_id = request_id.into();
        self.with_exclusive_lock(|file| {
            let mut folded = fold_file(file)?;
            match folded.ledger.reserve(
                session_id,
                req_id,
                amount,
                escrow_id,
                ttl_ns,
                observed_at,
            )? {
                ReserveOutcome::AlreadySettled(receipt) => {
                    Ok(ReserveGuardOutcome::AlreadySettled(receipt))
                }
                ReserveOutcome::Reserved {
                    reservation,
                    record,
                } => {
                    append_frame(file, &folded.tip_root, &record)?;
                    Ok(ReserveGuardOutcome::Reserved(BudgetReservation {
                        owner: self.clone(),
                        session_id: session_id.clone(),
                        reservation,
                        drop_clock: observed_at,
                        terminalized: false,
                    }))
                }
            }
        })
    }

    /// Reconciles a pinned indeterminate hold using explicit external evidence.
    pub fn reconcile_indeterminate(
        &self,
        session_id: &SessionId,
        request_id: impl Into<String>,
        outcome: IndeterminateReconcileOutcome,
        actual_cost: BudgetDimensions9,
        evidence_digest: ContentDigest,
        observed_at: TimestampNs,
    ) -> Result<BudgetAccountSnapshot, BudgetLedgerError> {
        let req_id = request_id.into();
        self.with_exclusive_lock(|file| {
            let mut folded = fold_file(file)?;
            let rec = folded.ledger.reconcile_indeterminate(
                session_id,
                req_id,
                outcome,
                actual_cost,
                evidence_digest,
                observed_at,
            )?;
            append_frame(file, &folded.tip_root, &rec)?;
            folded.ledger.snapshot(session_id)
        })
    }

    /// Explicitly cancels a session, reclaiming unused escrows and pinning live reservations as
    /// indeterminate holds.
    pub fn cancel_session(
        &self,
        session_id: &SessionId,
        reason: impl Into<String>,
        observed_at: TimestampNs,
    ) -> Result<BudgetAccountSnapshot, BudgetLedgerError> {
        let reason_str = reason.into();
        self.with_exclusive_lock(|file| {
            let mut folded = fold_file(file)?;
            let rec = folded
                .ledger
                .cancel_session(session_id, reason_str, observed_at)?;
            append_frame(file, &folded.tip_root, &rec)?;
            folded.ledger.snapshot(session_id)
        })
    }

    /// Reads the latest conserved 9-dimension snapshot directly from the durable journal.
    pub fn snapshot(
        &self,
        session_id: &SessionId,
    ) -> Result<BudgetAccountSnapshot, BudgetLedgerError> {
        self.with_exclusive_lock(|file| {
            let folded = fold_file(file)?;
            folded.ledger.snapshot(session_id)
        })
    }

    /// Lists all unreconciled indeterminate holds for `session_id`.
    pub fn indeterminate_holds(
        &self,
        session_id: &SessionId,
    ) -> Result<Vec<IndeterminateHold>, BudgetLedgerError> {
        self.with_exclusive_lock(|file| {
            let folded = fold_file(file)?;
            folded.ledger.indeterminate_holds(session_id)
        })
    }

    /// Lists all live active reservations for `session_id`.
    pub fn active_reservations(
        &self,
        session_id: &SessionId,
    ) -> Result<Vec<ActiveReservation>, BudgetLedgerError> {
        self.with_exclusive_lock(|file| {
            let folded = fold_file(file)?;
            folded.ledger.active_reservations(session_id)
        })
    }

    fn settle_by_id(
        &self,
        session_id: &SessionId,
        reservation_id: u64,
        actual_cost: BudgetDimensions9,
        observed_at: TimestampNs,
    ) -> Result<BudgetSettlementReceipt, BudgetLedgerError> {
        self.with_exclusive_lock(|file| {
            let mut folded = fold_file(file)?;
            let (receipt, rec) =
                folded
                    .ledger
                    .settle(session_id, reservation_id, actual_cost, observed_at)?;
            append_frame(file, &folded.tip_root, &rec)?;
            Ok(receipt)
        })
    }

    fn release_by_id(
        &self,
        session_id: &SessionId,
        reservation_id: u64,
        reason: ReservationReleaseReason,
        observed_at: TimestampNs,
    ) -> Result<BudgetReleaseReceipt, BudgetLedgerError> {
        self.with_exclusive_lock(|file| {
            let mut folded = fold_file(file)?;
            let (receipt, rec) =
                folded
                    .ledger
                    .release(session_id, reservation_id, reason, observed_at)?;
            append_frame(file, &folded.tip_root, &rec)?;
            Ok(receipt)
        })
    }

    fn mark_indeterminate_by_id(
        &self,
        session_id: &SessionId,
        reservation_id: u64,
        reason: IndeterminateHoldReason,
        min_observed_at: TimestampNs,
        clamp_to_session_clock: bool,
    ) -> Result<IndeterminateHoldReceipt, BudgetLedgerError> {
        self.with_exclusive_lock(|file| {
            let mut folded = fold_file(file)?;
            let effective_now = if clamp_to_session_clock {
                let snap = folded.ledger.snapshot(session_id)?;
                TimestampNs(min_observed_at.0.max(snap.last_observed_at.0))
            } else {
                min_observed_at
            };
            let (receipt, rec) = folded.ledger.mark_indeterminate(
                session_id,
                reservation_id,
                reason,
                effective_now,
            )?;
            append_frame(file, &folded.tip_root, &rec)?;
            Ok(receipt)
        })
    }

    fn with_exclusive_lock<T>(
        &self,
        f: impl FnOnce(&mut File) -> Result<T, BudgetLedgerError>,
    ) -> Result<T, BudgetLedgerError> {
        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&self.lock_path)
            .map_err(|e| BudgetLedgerError::CorruptJournal(format!("open lock: {e}")))?;
        lock_file
            .lock()
            .map_err(|e| BudgetLedgerError::CorruptJournal(format!("lock journal: {e}")))?;
        let mut journal_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&self.journal_path)
            .map_err(|e| BudgetLedgerError::CorruptJournal(format!("open journal: {e}")))?;
        let res = f(&mut journal_file);
        let _ = lock_file.unlock();
        res
    }
}

/// Outcome of [`BudgetJournalOwner::reserve`].
#[derive(Debug)]
pub enum ReserveGuardOutcome {
    /// Fresh affine reservation that MUST be settled, released, or marked indeterminate.
    Reserved(BudgetReservation),
    /// Caller replayed an already-settled `request_id`; returned idempotently with zero second debit.
    AlreadySettled(BudgetSettlementReceipt),
}

/// Affine `#[must_use]` RAII token representing one live durable budget reservation (§5.3).
///
/// Must terminate via exactly one of:
/// - [`Self::settle`]: commits exact actual spend (`<= reserved`) and returns remainder;
/// - [`Self::release`]: returns 100% on pre-binding refusal;
/// - [`Self::mark_indeterminate`]: pins the hold as indeterminate on pipe close / uncertain delivery.
///
/// Dropping without calling a terminalizer deterministically records an explicit
/// [`IndeterminateHoldReason::DroppedWithoutTerminalizer`] hold in the durable journal —
/// **never silent free spend**.
#[must_use = "BudgetReservation must be settled, released, or marked indeterminate; dropping pins an indeterminate hold"]
#[derive(Debug)]
pub struct BudgetReservation {
    owner: BudgetJournalOwner,
    session_id: SessionId,
    reservation: ActiveReservation,
    drop_clock: TimestampNs,
    terminalized: bool,
}

impl BudgetReservation {
    /// Metadata for this active reservation.
    #[must_use]
    pub const fn active(&self) -> &ActiveReservation {
        &self.reservation
    }

    /// Consumes the reservation, committing exact `actual_cost <= reserved` durably.
    pub fn settle(
        mut self,
        actual_cost: BudgetDimensions9,
        observed_at: TimestampNs,
    ) -> Result<BudgetSettlementReceipt, BudgetLedgerError> {
        let receipt = self.owner.settle_by_id(
            &self.session_id,
            self.reservation.reservation_id,
            actual_cost,
            observed_at,
        )?;
        self.terminalized = true;
        Ok(receipt)
    }

    /// Consumes the reservation on pre-binding refusal, returning 100% of reserved credit.
    pub fn release(
        mut self,
        reason: ReservationReleaseReason,
        observed_at: TimestampNs,
    ) -> Result<BudgetReleaseReceipt, BudgetLedgerError> {
        let receipt = self.owner.release_by_id(
            &self.session_id,
            self.reservation.reservation_id,
            reason,
            observed_at,
        )?;
        self.terminalized = true;
        Ok(receipt)
    }

    /// Consumes the reservation and pins it durably as an explicit indeterminate hold.
    pub fn mark_indeterminate(
        mut self,
        reason: IndeterminateHoldReason,
        observed_at: TimestampNs,
    ) -> Result<IndeterminateHoldReceipt, BudgetLedgerError> {
        let receipt = self.owner.mark_indeterminate_by_id(
            &self.session_id,
            self.reservation.reservation_id,
            reason,
            observed_at,
            false,
        )?;
        self.terminalized = true;
        Ok(receipt)
    }
}

impl Drop for BudgetReservation {
    fn drop(&mut self) {
        if !self.terminalized {
            let _ = self.owner.mark_indeterminate_by_id(
                &self.session_id,
                self.reservation.reservation_id,
                IndeterminateHoldReason::DroppedWithoutTerminalizer,
                self.drop_clock,
                true,
            );
            self.terminalized = true;
        }
    }
}

fn lock_path_for(journal_path: &Path) -> PathBuf {
    let mut os = journal_path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

fn compute_frame_root(
    payload_len: u32,
    prev_root: &[u8; 32],
    payload: &[u8],
) -> Result<[u8; 32], BudgetLedgerError> {
    let mut hasher = Sha256Hasher::new();
    hasher.update(FRAME_HASH_DOMAIN);
    hasher.update(&payload_len.to_be_bytes());
    hasher.update(prev_root);
    hasher.update(payload);
    hasher
        .finalize()
        .map_err(|_| BudgetLedgerError::ArithmeticOverflow)
}

fn append_frame(
    file: &mut File,
    prev_root: &ContentDigest,
    record: &BudgetJournalRecord,
) -> Result<ContentDigest, BudgetLedgerError> {
    let payload = record.encode_bytes();
    if payload.len() > MAX_BUDGET_RECORD_BYTES {
        return Err(BudgetLedgerError::CorruptJournal(
            "budget journal record exceeds ceiling".to_owned(),
        ));
    }
    let payload_len =
        u32::try_from(payload.len()).map_err(|_| BudgetLedgerError::ArithmeticOverflow)?;
    let frame_len = (payload.len() + BUDGET_JOURNAL_FRAME_OVERHEAD) as u64;
    let cur_len = file
        .metadata()
        .map_err(|e| BudgetLedgerError::CorruptJournal(format!("metadata: {e}")))?
        .len();
    if cur_len.saturating_add(frame_len) > MAX_BUDGET_JOURNAL_BYTES {
        return Err(BudgetLedgerError::CorruptJournal(
            "budget journal byte ceiling exceeded".to_owned(),
        ));
    }
    let prev_bytes = prev_root.bytes();
    let next_root = compute_frame_root(payload_len, &prev_bytes, &payload)?;
    let mut frame = Vec::with_capacity(payload.len() + BUDGET_JOURNAL_FRAME_OVERHEAD);
    frame.extend_from_slice(&payload_len.to_be_bytes());
    frame.extend_from_slice(&prev_bytes);
    frame.extend_from_slice(&payload);
    frame.extend_from_slice(&next_root);

    file.seek(SeekFrom::End(0))
        .map_err(|e| BudgetLedgerError::CorruptJournal(format!("seek end: {e}")))?;
    file.write_all(&frame)
        .map_err(|e| BudgetLedgerError::CorruptJournal(format!("write frame: {e}")))?;
    file.sync_data()
        .map_err(|e| BudgetLedgerError::CorruptJournal(format!("sync frame: {e}")))?;
    Ok(ContentDigest::new(DigestAlgorithm::Sha256, next_root))
}

fn fold_file(file: &mut File) -> Result<ColdBudgetFold, BudgetLedgerError> {
    let file_len = file
        .metadata()
        .map_err(|e| BudgetLedgerError::CorruptJournal(format!("metadata: {e}")))?
        .len();
    if file_len > MAX_BUDGET_JOURNAL_BYTES {
        return Err(BudgetLedgerError::CorruptJournal(
            "journal exceeds maximum admitted size".to_owned(),
        ));
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|e| BudgetLedgerError::CorruptJournal(format!("seek start: {e}")))?;
    let mut bytes = Vec::with_capacity(usize::try_from(file_len).unwrap_or(0));
    file.read_to_end(&mut bytes)
        .map_err(|e| BudgetLedgerError::CorruptJournal(format!("read journal: {e}")))?;

    if bytes.len() < BUDGET_JOURNAL_HEADER_LEN {
        if bytes.starts_with(b"FSSJ")
            || bytes
                .windows(32)
                .any(|w| w.starts_with(b"fss.reference_session_checkpoint"))
        {
            return Err(BudgetLedgerError::LegacyJournalRenewalRequired);
        }
        return Err(BudgetLedgerError::CorruptJournal(
            "truncated budget journal header".to_owned(),
        ));
    }
    if bytes[..8] != BUDGET_JOURNAL_MAGIC {
        if bytes.starts_with(b"FSSJ")
            || bytes.starts_with(b"fss.reference_session_checkpoint")
            || bytes
                .windows(32)
                .any(|w| w.starts_with(b"fss.reference_session_checkpoint"))
        {
            return Err(BudgetLedgerError::LegacyJournalRenewalRequired);
        }
        return Err(BudgetLedgerError::CorruptJournal(
            "invalid budget journal magic".to_owned(),
        ));
    }
    let version = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    if version != BUDGET_JOURNAL_VERSION {
        return Err(BudgetLedgerError::LegacyJournalRenewalRequired);
    }

    let mut pos = BUDGET_JOURNAL_HEADER_LEN;
    let mut prev_root = [0_u8; 32];
    let mut ledger = DoubleEntryBudgetLedger::new();
    let mut record_count = 0_usize;

    while pos < bytes.len() {
        let remaining = bytes.len() - pos;
        if remaining < BUDGET_JOURNAL_FRAME_OVERHEAD {
            return Err(BudgetLedgerError::CorruptJournal(format!(
                "torn budget journal tail at offset {pos} ({remaining} trailing bytes)"
            )));
        }
        let payload_len =
            u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
                as usize;
        if payload_len > MAX_BUDGET_RECORD_BYTES {
            return Err(BudgetLedgerError::CorruptJournal(format!(
                "oversized budget record ({payload_len} bytes) at offset {pos}"
            )));
        }
        let frame_total = payload_len
            .checked_add(BUDGET_JOURNAL_FRAME_OVERHEAD)
            .ok_or(BudgetLedgerError::ArithmeticOverflow)?;
        if remaining < frame_total {
            return Err(BudgetLedgerError::CorruptJournal(format!(
                "torn budget journal frame at offset {pos}: need {frame_total} bytes, have {remaining}"
            )));
        }
        let stored_prev = &bytes[pos + 4..pos + 36];
        if stored_prev != prev_root {
            return Err(BudgetLedgerError::CorruptJournal(format!(
                "broken hash chain at offset {pos}"
            )));
        }
        let payload = &bytes[pos + 36..pos + 36 + payload_len];
        let stored_root = &bytes[pos + 36 + payload_len..pos + frame_total];
        let expected_root = compute_frame_root(
            u32::try_from(payload_len).map_err(|_| BudgetLedgerError::ArithmeticOverflow)?,
            &prev_root,
            payload,
        )?;
        if stored_root != expected_root {
            return Err(BudgetLedgerError::CorruptJournal(format!(
                "corrupt frame digest at offset {pos}"
            )));
        }
        let record = BudgetJournalRecord::decode_bytes(payload)
            .map_err(|e| BudgetLedgerError::CorruptJournal(format!("decode at {pos}: {e}")))?;
        ledger.apply_record(&record)?;
        prev_root = expected_root;
        pos += frame_total;
        record_count += 1;
    }

    ledger.verify_all_conservation()?;
    Ok(ColdBudgetFold {
        ledger,
        record_count,
        byte_len: file_len,
        tip_root: ContentDigest::new(DigestAlgorithm::Sha256, prev_root),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempJournal {
        dir: PathBuf,
        path: PathBuf,
    }

    impl TempJournal {
        fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
            let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "fss-rc90-budget-{label}-{}-{n}",
                std::process::id()
            ));
            fs::create_dir_all(&dir)?;
            let path = dir.join("session-budget.fssbl");
            Ok(Self { dir, path })
        }
    }

    impl Drop for TempJournal {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn dropping_unterminalized_reservation_pins_indeterminate_hold_durably()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempJournal::new("drop-indeterminate")?;
        let owner = BudgetJournalOwner::open_or_create(&tmp.path)?;
        let sid = SessionId::parse("sess:drop:1")?;
        owner.open_grant(
            sid.clone(),
            BudgetDimensions9::tokens_only(800),
            TimestampNs(10),
        )?;

        {
            let ReserveGuardOutcome::Reserved(res) = owner.reserve(
                &sid,
                "req:dropped:1",
                BudgetDimensions9::tokens_only(120),
                None,
                500,
                TimestampNs(20),
            )?
            else {
                return Err("expected fresh reservation".into());
            };
            // Deliberately drop `res` without calling settle/release/mark_indeterminate!
            drop(res);
        }

        // Cold independent reopen with zero warm cache sees the pinned indeterminate hold!
        let cold = BudgetJournalOwner::cold_fold_read_only(&tmp.path)?;
        let snap = cold.ledger.snapshot(&sid)?;
        assert_eq!(snap.available.tokens, 680);
        assert_eq!(snap.reserved.tokens, 0);
        assert_eq!(snap.indeterminate.tokens, 120);
        assert_eq!(snap.conservation_residual(), [0; 9]);

        // Replaying the dropped request_id cannot reclaim uncertain spend for free!
        assert_eq!(
            owner
                .reserve(
                    &sid,
                    "req:dropped:1",
                    BudgetDimensions9::tokens_only(120),
                    None,
                    500,
                    TimestampNs(30),
                )
                .map(|_| ()),
            Err(BudgetLedgerError::IndeterminateReconciliationRequired)
        );
        Ok(())
    }

    #[test]
    fn torn_tail_and_legacy_journal_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempJournal::new("torn-legacy")?;
        let owner = BudgetJournalOwner::open_or_create(&tmp.path)?;
        let sid = SessionId::parse("sess:torn:1")?;
        owner.open_grant(sid, BudgetDimensions9::tokens_only(500), TimestampNs(1))?;

        // Append 7 truncated garbage tail bytes -> cold fold MUST fail closed!
        let mut f = OpenOptions::new().append(true).open(&tmp.path)?;
        f.write_all(&[0, 0, 0, 50, 1, 2, 3])?;
        f.sync_data()?;
        assert!(matches!(
            BudgetJournalOwner::cold_fold_read_only(&tmp.path),
            Err(BudgetLedgerError::CorruptJournal(_))
        ));

        // Legacy session journal header without FSSBL1 -> LegacyJournalRenewalRequired!
        let legacy_path = tmp.dir.join("legacy.journal");
        fs::write(&legacy_path, b"FSSJ\0\0\0\x01legacy-session-record")?;
        assert!(matches!(
            BudgetJournalOwner::open_existing(&legacy_path),
            Err(BudgetLedgerError::LegacyJournalRenewalRequired)
        ));
        Ok(())
    }
}
