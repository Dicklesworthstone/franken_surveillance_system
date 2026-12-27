#![forbid(unsafe_code)]
//! Read-only retention inspection at one verified authority head.
//!
//! These entrypoints never open a publisher, acquire a writer lock or recover a journal.
//! Native hold transitions and policy generations remain authoritative. Opening metadata,
//! reconstructing records and rechecking every dependency share one nonrenewing allowance.

use std::path::Path;

use fss_core::region::ContextAuthority;
use fss_core::{ContentDigest, LedgerAnchor};

use super::holds::{CAP_HOLD_PREPARE, HoldError, HoldRecord, retained_hold_records};
use super::retention::policy::{PolicyError, RetentionPolicyRecord, retained_policy_records};
use crate::ReplayCx;

mod intents;
use crate::agent_orient::{MetadataReadBudget, OrientLimits};
use crate::ingest::FileIngestError;
use crate::retained_source::{
    ImmutableRetainedReadLimits, ImmutableRetainedSource, RetainedReadUsage, RetainedSource,
};
pub(super) use intents::Preparation;
pub use intents::{RetentionIntent, RetentionRequestOwner};

#[cfg(test)]
#[path = "inspection/tests.rs"]
mod tests;

/// Maximum payload bytes across metadata, native records and final revalidation.
pub const MAX_INSPECTION_READ_BYTES: usize = 256 * 1024 * 1024;
/// Maximum payload read attempts across the complete inspection.
pub const MAX_INSPECTION_READ_OBJECTS: usize = 65_536;
/// Final cooperative checkpoint, before any successful result escapes the owner.
pub const STAGE_INSPECTION_FINAL: &str = "retention_inspection:final";

/// Bounded defaults; callers may narrow these allowances but cannot widen them.
#[must_use]
pub fn inspection_limits() -> ImmutableRetainedReadLimits {
    ImmutableRetainedReadLimits {
        snapshot: OrientLimits::default(),
        max_read_bytes: MAX_INSPECTION_READ_BYTES,
        max_read_objects: MAX_INSPECTION_READ_OBJECTS,
    }
}

/// Fully verified native retention records at one unchanged committed authority head.
#[derive(Clone, Debug)]
pub struct RetentionInspection<Record> {
    /// Exact opening anchor, verified again immediately before return.
    pub anchor: LedgerAnchor,
    /// Current records in the native owner's deterministic order, including terminal states.
    pub records: Vec<Record>,
    /// Aggregate payload bytes and read attempts, including final verification.
    pub read_usage: RetainedReadUsage,
}

/// Inspect current holds, including release and approved-expiry records, alongside a writer.
/// Requires retention-prepare authority; it grants neither media access nor a hold mutation.
pub fn inspect_holds(
    root: &Path,
    authority: &ContextAuthority,
    limits: ImmutableRetainedReadLimits,
    cx: &ReplayCx,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> Result<RetentionInspection<HoldRecord>, HoldError> {
    inspect(root, authority, limits, cx, cancelled, |source| {
        retained_hold_records(source, cx)
    })
}

/// Inspect current policy generations and their retained impact records alongside a writer.
/// All history is verified before any caller applies a sensor filter. Missing custody is a
/// refusal, never an absent policy; reading policy metadata does not read source media.
pub fn inspect_policies(
    root: &Path,
    authority: &ContextAuthority,
    limits: ImmutableRetainedReadLimits,
    cx: &ReplayCx,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> Result<RetentionInspection<RetentionPolicyRecord>, PolicyError> {
    inspect(root, authority, limits, cx, cancelled, |source| {
        retained_policy_records(source, cx)
    })
}

/// The two metadata collections behind the operational holds query.
/// Both the records and empty results are valid only at this exact anchor.
#[derive(Debug)]
pub struct RetentionInventory {
    /// Opening anchor verified again after reconstructing both collections.
    pub anchor: LedgerAnchor,
    /// Evidence watermark on that exact snapshot, independent of operator time.
    pub latest_evidence_time: fss_core::TimestampNs,
    /// Every hold head including terminal states.
    pub holds: Vec<HoldRecord>,
    /// All current policy generations before any sensor filtering.
    pub policies: Vec<RetentionPolicyRecord>,
    /// Total charged work including the caller's previous metadata reads.
    pub read_usage: RetainedReadUsage,
}

/// A failed constituent or admission withholds the entire inventory.
#[derive(Debug)]
pub enum InventoryError {
    /// Retention read capability or identity mismatch.
    Unauthorized,
    /// A supplied work limit exceeds the caller's authority.
    Limit,
    /// The caller cancelled before final verification.
    Cancelled,
    /// Shared deployment or custody verification failed.
    Source(Box<FileIngestError>),
    /// The hold owner rejected its records.
    Holds(HoldError),
    /// The policy owner rejected its records.
    Policies(PolicyError),
}

impl From<FileIngestError> for InventoryError {
    fn from(error: FileIngestError) -> Self {
        match error {
            FileIngestError::CancellationRequested { .. } => Self::Cancelled,
            other => Self::Source(Box::new(other)),
        }
    }
}

impl std::fmt::Display for InventoryError {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Holds(error) => write!(out, "hold records refused ({})", error.stable_id()),
            Self::Policies(error) => {
                write!(out, "retention policies refused ({})", error.stable_id())
            }
            Self::Source(_) => out.write_str("retained metadata could not be verified"),
            Self::Unauthorized => out.write_str("retention inspection is not authorized"),
            Self::Limit => out.write_str("retention inventory exceeds the read allowance"),
            Self::Cancelled => out.write_str("retention inspection cancelled"),
        }
    }
}
impl std::error::Error for InventoryError {}

impl InspectionFailure for InventoryError {
    fn unauthorized() -> Self {
        Self::Unauthorized
    }
    fn limit() -> Self {
        Self::Limit
    }
    fn cancelled() -> Self {
        Self::Cancelled
    }
}

/// Inspect holds and policies together using the same source, budget, and
/// final verification. A second inspection cannot supply missing rows.
pub fn inspect_inventory(
    root: &Path,
    authority: &ContextAuthority,
    limits: ImmutableRetainedReadLimits,
    cx: &ReplayCx,
    cancelled: &(dyn Fn() -> bool + Sync),
    budget: MetadataReadBudget,
) -> Result<RetentionInventory, InventoryError> {
    let ((holds, policies, latest_evidence_time), anchor, read_usage) =
        inspect_with_budget(root, authority, limits, cx, cancelled, budget, |source| {
            let holds = retained_hold_records(source, cx).map_err(InventoryError::Holds)?;
            let policies = retained_policy_records(source, cx).map_err(InventoryError::Policies)?;
            Ok::<_, InventoryError>((holds, policies, source.snapshot().latest_evidence_time))
        })?;
    Ok(RetentionInventory {
        anchor,
        latest_evidence_time,
        holds,
        policies,
        read_usage,
    })
}

trait InspectionFailure: From<FileIngestError> {
    fn unauthorized() -> Self;
    fn limit() -> Self;
    fn cancelled() -> Self;
}

impl InspectionFailure for HoldError {
    fn unauthorized() -> Self {
        Self::Unauthorized
    }
    fn limit() -> Self {
        Self::Limit
    }
    fn cancelled() -> Self {
        Self::Cancelled
    }
}
impl InspectionFailure for PolicyError {
    fn unauthorized() -> Self {
        Self::Unauthorized
    }
    fn limit() -> Self {
        Self::Limit
    }
    fn cancelled() -> Self {
        Self::Cancelled
    }
}

fn inspect<Record, Failure: InspectionFailure>(
    root: &Path,
    authority: &ContextAuthority,
    limits: ImmutableRetainedReadLimits,
    cx: &ReplayCx,
    cancelled: &(dyn Fn() -> bool + Sync),
    read: impl FnOnce(&ImmutableRetainedSource<'_>) -> Result<Vec<Record>, Failure>,
) -> Result<RetentionInspection<Record>, Failure> {
    let (records, anchor, read_usage) = inspect_with_budget(
        root,
        authority,
        limits,
        cx,
        cancelled,
        limits.metadata_budget(),
        read,
    )?;
    Ok(RetentionInspection {
        anchor,
        records,
        read_usage,
    })
}

fn inspect_with_budget<Rows, Failure: InspectionFailure>(
    root: &Path,
    authority: &ContextAuthority,
    limits: ImmutableRetainedReadLimits,
    cx: &ReplayCx,
    cancelled: &(dyn Fn() -> bool + Sync),
    budget: MetadataReadBudget,
    read: impl FnOnce(&ImmutableRetainedSource<'_>) -> Result<Rows, Failure>,
) -> Result<(Rows, LedgerAnchor, RetainedReadUsage), Failure> {
    // Admission happens before filesystem access. Binding only the principal while allowing
    // a different site, root or enlarged read budget would silently widen the caller's grant.
    if authority.validate().is_err()
        || authority.cancellation_reason.is_some()
        || !authority.has_capability(CAP_HOLD_PREPARE)
        || authority.principal != cx.io_authority().principal()
        || authority.principal.len() > 256
        || root != cx.root_dir()
    {
        return Err(Failure::unauthorized());
    }
    let ceiling = inspection_limits();
    let snapshot = limits.snapshot;
    if limits.max_read_bytes == 0
        || limits.max_read_bytes > ceiling.max_read_bytes
        || limits.max_read_bytes as u64 > authority.budgets.bytes
        || limits.max_read_objects == 0
        || limits.max_read_objects > ceiling.max_read_objects
        || limits.max_read_objects as u64 > authority.budgets.storage_operations
        || snapshot.max_layout_bytes == 0
        || snapshot.max_layout_bytes > ceiling.snapshot.max_layout_bytes
        || snapshot.max_journal_bytes == 0
        || snapshot.max_journal_bytes > ceiling.snapshot.max_journal_bytes
        || snapshot.max_object_bytes == 0
        || snapshot.max_object_bytes > ceiling.snapshot.max_object_bytes
        || snapshot.max_events == 0
        || snapshot.max_events > ceiling.snapshot.max_events
        || snapshot.max_revisions_per_event == 0
        || snapshot.max_revisions_per_event > ceiling.snapshot.max_revisions_per_event
    {
        return Err(Failure::limit());
    }
    if cancelled() || cx.checkpoint("retention_inspection:read").is_err() {
        return Err(Failure::cancelled());
    }
    let source =
        ImmutableRetainedSource::open_with_metadata_budget(root, limits, cx, cancelled, budget)?;
    if authority.anchor_universe != ContentDigest::sha256(source.site_lineage().as_bytes())
        || source.site_lineage().len() > 256
    {
        return Err(Failure::unauthorized());
    }
    let records = read(&source)?;
    if cancelled() || cx.checkpoint(STAGE_INSPECTION_FINAL).is_err() {
        return Err(Failure::cancelled());
    }
    // Even an empty registry is a statement about an exact head. Rehash metadata, selected
    // records, custody and both journal roots before exposing either records or emptiness.
    source.revalidate_snapshot_metadata()?;
    source.revalidate()?;
    Ok((records, source.current_anchor().clone(), source.usage()))
}
