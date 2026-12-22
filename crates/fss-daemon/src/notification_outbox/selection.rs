#![forbid(unsafe_code)]
//! Immutable, bounded selection from retained incident membership.

use std::path::Path;
use std::sync::Arc;

use fss_core::{ContentDigest, EventId};
use fss_ipc::NotificationAdmission;
use fss_object::SpoolIo;
use fss_runtime::effect_journal::{EffectJournalPin, EffectPersistenceError};

use super::{
    DurableNotificationOutbox, MAX_NOTIFICATION_INSPECTION_ENTRIES, NotificationCandidate,
    NotificationOutboxEntry, NotificationOutboxSnapshot, StandingReview, files,
};

/// A retained revision, including withdrawals and decisions between first and latest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NotificationHistoryObservation {
    /// One-based position in the review journal. Record one is the scope header.
    pub record: u64,
    /// Revision numbers absent from this journal since the previous observation
    /// of this event, or before the first. No inference about their eligibility.
    pub unobserved_revisions_before: u64,
    /// Exact original event references.
    pub event: NotificationCandidate,
    /// Only the decision retained on this record. None means unknown.
    pub standing_admission: Option<StandingReview>,
}

/// A bounded historical inspection. Even a complete traversal proves no current authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NotificationHistoryPage {
    /// Deployment whose exclusive custody was checked.
    pub deployment_id: String,
    /// Contract identity at the pinned journal.
    pub contract_basis_digest: ContentDigest,
    /// Exact pin required to continue.
    pub head: EffectJournalPin,
    /// Requested event, including when no observation is retained.
    pub event_id: EventId,
    /// Absent for an unknown incident. Never construct a candidate from the query.
    pub candidate_id: Option<ContentDigest>,
    /// Count across all pages for this incident.
    pub total_observations: usize,
    /// Number of observations skipped through the supplied cursor.
    pub skipped: usize,
    /// Original journal order, strictly increasing in event revision.
    pub observations: Vec<NotificationHistoryObservation>,
    /// Last returned journal position when more observations exist at this pin.
    pub next_cursor: Option<u64>,
}

/// The stopped-site reader never infers delivery or escalation from a queue entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NotificationHistoryMode {
    /// Every retained observation, including withdrawn or terminal revisions.
    All,
    /// Omit only gap-free, review-eligible observations where every rule queued.
    GapsAndHolds,
}

impl NotificationHistoryMode {
    /// Stable CLI and machine-output spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::GapsAndHolds => "gaps-and-holds",
        }
    }
}

/// One historical observation, projected without private rule or route identities.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NotificationSiteHistoryRow {
    /// Stable identity shared by all retained observations of one incident.
    pub candidate_id: ContentDigest,
    /// One-based record position in the original journal.
    pub record: u64,
    /// Missing revision numbers since the preceding observation of this incident.
    pub unobserved_revisions_before: u64,
    /// Original event and commit references.
    pub event: NotificationCandidate,
    /// Original decision counts or the reason an evaluation is unavailable.
    pub standing_admission: NotificationAdmission,
}

/// Bounded discovery across incidents at one verified journal head.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NotificationSiteHistoryPage {
    /// Site whose existing custody was checked.
    pub deployment_id: String,
    /// Original contract identity.
    pub contract_basis_digest: ContentDigest,
    /// Exact journal generation required to continue.
    pub head: EffectJournalPin,
    /// Which observations are included.
    pub mode: NotificationHistoryMode,
    /// Distinct incidents in the complete journal.
    pub total_entries: usize,
    /// All observations excluding the scope header.
    pub total_observations: usize,
    /// Observations in this mode across all pages.
    pub matched_observations: usize,
    /// Matching observations up to and including the supplied cursor.
    pub skipped: usize,
    /// Matching records in append order.
    pub observations: Vec<NotificationSiteHistoryRow>,
    /// Last returned record when more matches remain.
    pub next_cursor: Option<u64>,
}

/// An expired query can be restarted. Failed journal custody needs reconciliation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NotificationHistoryError {
    /// The requested head or cursor does not identify the selected history.
    Stale,
    /// The store, canonical replay or inspection budget refused the request.
    Persistence(EffectPersistenceError),
}

impl From<EffectPersistenceError> for NotificationHistoryError {
    fn from(error: EffectPersistenceError) -> Self {
        Self::Persistence(error)
    }
}

impl std::fmt::Display for NotificationHistoryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Stale => f.write_str(
                "notification history head or cursor changed. Restart this query without a cursor or head pin",
            ),
            Self::Persistence(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for NotificationHistoryError {}

/// Selects one event during the normal full replay of a stopped site's existing journal.
/// A continuation must identify a record of that same event at the same exact head.
/// A late custody or replay failure discards even an already full page.
pub fn inspect_notification_history(
    root: &Path,
    deployment_id: &str,
    io: Arc<dyn SpoolIo>,
    event_id: &EventId,
    maximum: usize,
    after_record: Option<u64>,
    expected_head: Option<EffectJournalPin>,
) -> Result<NotificationHistoryPage, NotificationHistoryError> {
    let history = read_history(
        root,
        deployment_id,
        io,
        HistoryTarget::Event(event_id),
        maximum,
        after_record,
        expected_head,
    )?;
    let entry = history.owner.entry_for_event(event_id);
    Ok(NotificationHistoryPage {
        deployment_id: history.owner.scope.deployment_id.clone(),
        contract_basis_digest: history.owner.scope.basis_digest,
        head: history.head,
        event_id: event_id.clone(),
        candidate_id: entry.map(|entry| entry.candidate_id),
        total_observations: history.matched,
        skipped: history.skipped,
        observations: history.rows.into_iter().map(|(_, row)| row).collect(),
        next_cursor: history.next_cursor,
    })
}

/// Discover retained incidents and intermediate holds without knowing an event ID.
/// A cursor must itself match the selected mode at the requested journal head.
pub fn inspect_notification_site_history(
    root: &Path,
    deployment_id: &str,
    io: Arc<dyn SpoolIo>,
    mode: NotificationHistoryMode,
    maximum: usize,
    after_record: Option<u64>,
    expected_head: Option<EffectJournalPin>,
) -> Result<NotificationSiteHistoryPage, NotificationHistoryError> {
    let history = read_history(
        root,
        deployment_id,
        io,
        HistoryTarget::Site(mode),
        maximum,
        after_record,
        expected_head,
    )?;
    let observations = history
        .rows
        .into_iter()
        .map(|(candidate_id, row)| {
            let standing_admission = row
                .standing_admission
                .as_ref()
                .map(StandingReview::live_counts)
                .transpose()?
                .unwrap_or(NotificationAdmission::Unknown);
            Ok(NotificationSiteHistoryRow {
                candidate_id,
                record: row.record,
                unobserved_revisions_before: row.unobserved_revisions_before,
                event: row.event,
                standing_admission,
            })
        })
        .collect::<Result<Vec<_>, EffectPersistenceError>>()?;
    Ok(NotificationSiteHistoryPage {
        deployment_id: history.owner.scope.deployment_id.clone(),
        contract_basis_digest: history.owner.scope.basis_digest,
        head: history.head,
        mode,
        total_entries: history.owner.len(),
        total_observations: history.owner.revisions.len(),
        matched_observations: history.matched,
        skipped: history.skipped,
        observations,
        next_cursor: history.next_cursor,
    })
}

enum HistoryTarget<'a> {
    Event(&'a EventId),
    Site(NotificationHistoryMode),
}

struct HistoryRead {
    owner: DurableNotificationOutbox,
    head: EffectJournalPin,
    matched: usize,
    skipped: usize,
    rows: Vec<(ContentDigest, NotificationHistoryObservation)>,
    next_cursor: Option<u64>,
}

fn read_history(
    root: &Path,
    deployment_id: &str,
    io: Arc<dyn SpoolIo>,
    target: HistoryTarget<'_>,
    maximum: usize,
    after_record: Option<u64>,
    expected_head: Option<EffectJournalPin>,
) -> Result<HistoryRead, NotificationHistoryError> {
    if !(1..=MAX_NOTIFICATION_INSPECTION_ENTRIES).contains(&maximum) {
        return Err(EffectPersistenceError::Capacity.into());
    }
    if after_record.is_some() && expected_head.is_none() {
        return Err(NotificationHistoryError::Stale);
    }
    let (scope, store, _) = files::open_store(root, deployment_id, io, false)?;
    let mut observations = Vec::with_capacity(maximum);
    let mut matched = 0;
    let mut skipped = 0;
    let mut started = after_record.is_none();
    let owner = DurableNotificationOutbox::replay(
        scope,
        store,
        super::ReplayAccess::Inspect,
        |record, candidate_id, event, admission, gap| {
            match target {
                HistoryTarget::Event(id) if &event.event_id != id => return,
                HistoryTarget::Site(NotificationHistoryMode::GapsAndHolds)
                    if gap == 0
                        && event.is_review_required()
                        && admission.is_some_and(StandingReview::all_queued) =>
                {
                    return;
                }
                _ => {}
            }
            matched += 1;
            if !started {
                skipped += 1;
                started = Some(record) == after_record;
            } else if observations.len() < maximum {
                observations.push((
                    candidate_id,
                    NotificationHistoryObservation {
                        record,
                        unobserved_revisions_before: gap,
                        event: event.clone(),
                        standing_admission: admission.cloned(),
                    },
                ));
            }
        },
    )?;
    let head = owner.retained_head()?;
    if !started || expected_head.is_some_and(|pin| pin != head) {
        return Err(NotificationHistoryError::Stale);
    }
    let next_cursor = if skipped + observations.len() < matched {
        observations.last().map(|(_, row)| row.record)
    } else {
        None
    };
    Ok(HistoryRead {
        owner,
        head,
        matched,
        skipped,
        rows: observations,
        next_cursor,
    })
}

/// One exact page of retained incidents, including withdrawn and terminal entries.
///
/// Only an admitted outbox owner can construct a selection. Membership and order do not
/// change when its source owner advances or closes. This is a retained-membership record,
/// not continuing physical-custody verification, current source validation, or permission
/// to dispatch. Consumers must separately revalidate current canonical event authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NotificationOutboxSelection {
    deployment_id: String,
    deployment_root_digest: ContentDigest,
    contract_basis_digest: ContentDigest,
    head: EffectJournalPin,
    after_event_id: Option<EventId>,
    maximum: usize,
    total_entries: usize,
    review_required_entries: usize,
    entries: Vec<NotificationOutboxEntry>,
    next_cursor: Option<EventId>,
}

impl NotificationOutboxSelection {
    /// Deployment identity admitted when the retained journal was opened.
    #[must_use]
    pub fn deployment_id(&self) -> &str {
        &self.deployment_id
    }

    /// Deployment root to which the retained candidate identities are bound.
    #[must_use]
    pub const fn deployment_root_digest(&self) -> ContentDigest {
        self.deployment_root_digest
    }

    /// Contract basis under which the retained history was admitted.
    #[must_use]
    pub const fn contract_basis_digest(&self) -> ContentDigest {
        self.contract_basis_digest
    }

    /// Exact retained outbox head shared by every page in this traversal.
    #[must_use]
    pub const fn head(&self) -> EffectJournalPin {
        self.head
    }

    /// Exclusive event-ID cursor supplied for this page, if any.
    #[must_use]
    pub const fn after_event_id(&self) -> Option<&EventId> {
        self.after_event_id.as_ref()
    }

    /// Requested upper bound on examined incidents; no eligibility filtering occurs.
    #[must_use]
    pub const fn maximum(&self) -> usize {
        self.maximum
    }

    /// Total incidents in the retained inventory, including other pages and withdrawals.
    #[must_use]
    pub const fn total_entries(&self) -> usize {
        self.total_entries
    }

    /// Inventory-wide count of retained review candidates, without current authority.
    #[must_use]
    pub const fn review_required_entries(&self) -> usize {
        self.review_required_entries
    }

    /// Complete selected membership in strictly increasing event-ID order.
    #[must_use]
    pub fn entries(&self) -> &[NotificationOutboxEntry] {
        &self.entries
    }

    /// Cursor for the next page at this same head; none means the inventory was exhausted.
    #[must_use]
    pub const fn next_cursor(&self) -> Option<&EventId> {
        self.next_cursor.as_ref()
    }
}

impl DurableNotificationOutbox {
    /// Selects at most `maximum` incidents in event-ID order without skipping withheld,
    /// terminal, or previously attempted entries. No dispatch or status lookup occurs.
    ///
    /// `maximum` must be in `1..=MAX_NOTIFICATION_INSPECTION_ENTRIES`. A cursor requires the
    /// exact prior head and must identify a retained incident. Changed heads, missing cursor
    /// pins, and unknown cursors return [`EffectPersistenceError::PinMismatch`]; invalid
    /// bounds return [`EffectPersistenceError::Capacity`]. Reopening does not change order.
    pub fn select(
        &self,
        maximum: usize,
        after: Option<&EventId>,
        expected_head: Option<EffectJournalPin>,
    ) -> Result<NotificationOutboxSelection, EffectPersistenceError> {
        self.retained_snapshot()?
            .select(maximum, after, expected_head)
    }
}

impl NotificationOutboxSnapshot {
    /// Shared selection contract for held outbox owners and immutable live review snapshots.
    pub(crate) fn select(
        &self,
        maximum: usize,
        after: Option<&EventId>,
        expected_head: Option<EffectJournalPin>,
    ) -> Result<NotificationOutboxSelection, EffectPersistenceError> {
        if maximum == 0 || maximum > MAX_NOTIFICATION_INSPECTION_ENTRIES {
            return Err(EffectPersistenceError::Capacity);
        }
        if after.is_some() && expected_head.is_none()
            || expected_head.is_some_and(|head| head != self.head)
        {
            return Err(EffectPersistenceError::PinMismatch);
        }
        let start = match after {
            None => 0,
            Some(id) => self
                .entries
                .binary_search_by(|entry| entry.latest.event_id.cmp(id))
                .map(|offset| offset + 1)
                .map_err(|_| EffectPersistenceError::PinMismatch)?,
        };
        let end = start.saturating_add(maximum).min(self.entries.len());
        let entries: Vec<_> = self.entries[start..end]
            .iter()
            .map(|entry| entry.as_ref().clone())
            .collect();
        let next_cursor = if end < self.entries.len() {
            entries.last().map(|entry| entry.latest.event_id.clone())
        } else {
            None
        };
        Ok(NotificationOutboxSelection {
            deployment_id: self.deployment_id.clone(),
            deployment_root_digest: self.deployment_root_digest,
            contract_basis_digest: self.contract_basis_digest,
            head: self.head,
            after_event_id: after.cloned(),
            maximum,
            total_entries: self.entries.len(),
            review_required_entries: self.review_required_entries,
            entries,
            next_cursor,
        })
    }
}
