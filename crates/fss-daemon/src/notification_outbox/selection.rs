#![forbid(unsafe_code)]
//! Immutable, bounded selection from retained incident membership.

use fss_core::{ContentDigest, EventId};
use fss_runtime::effect_journal::{EffectJournalPin, EffectPersistenceError};

use super::{
    DurableNotificationOutbox, MAX_NOTIFICATION_INSPECTION_ENTRIES, NotificationOutboxEntry,
    NotificationOutboxSnapshot,
};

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
