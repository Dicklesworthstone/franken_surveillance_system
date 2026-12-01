#![forbid(unsafe_code)]
//! Immutable retained references for bounded live review, without fresh event authority.

use std::sync::Arc;

use fss_core::ContentDigest;
use fss_runtime::effect_journal::{EffectJournalPin, EffectPersistenceError};

use super::{DurableNotificationOutbox, NotificationOutboxEntry, invalid};

/// Complete bounded index shared between the outbox owner and local readers.
/// Entries are ordered by event ID. Advancing the owner copies only changed entries,
/// so a reader's old snapshot remains exact while normal incident updates continue.
#[derive(Clone, Debug)]
pub(crate) struct NotificationOutboxSnapshot {
    pub(crate) deployment_id: String,
    pub(crate) deployment_root_digest: ContentDigest,
    pub(crate) contract_basis_digest: ContentDigest,
    pub(crate) head: EffectJournalPin,
    pub(crate) review_required_entries: usize,
    pub(crate) entries: Arc<[Arc<NotificationOutboxEntry>]>,
}

impl DurableNotificationOutbox {
    /// Returns retained custody identity without rereading or claiming current source validity.
    pub(crate) fn retained_head(&self) -> Result<EffectJournalPin, EffectPersistenceError> {
        if self.poisoned {
            return Err(EffectPersistenceError::Poisoned);
        }
        self.store
            .head()
            .ok_or_else(|| invalid("notification bootstrap is missing"))
    }

    /// Shares at most MAX_NOTIFICATION_CANDIDATES entries. Callers reuse this index while
    /// the journal head is unchanged and copy only one bounded page into each IPC response.
    pub(crate) fn retained_snapshot(
        &self,
    ) -> Result<NotificationOutboxSnapshot, EffectPersistenceError> {
        let head = self.retained_head()?;
        Ok(NotificationOutboxSnapshot {
            deployment_id: self.scope.deployment_id.clone(),
            deployment_root_digest: self.scope.root_digest,
            contract_basis_digest: self.scope.basis_digest,
            head,
            review_required_entries: self.review_required_count(),
            entries: self.entries.values().map(Arc::clone).collect(),
        })
    }
}
