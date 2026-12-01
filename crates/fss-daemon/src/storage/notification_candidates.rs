#![forbid(unsafe_code)]
//! Bounded discovery of canonically committed event revisions for the inert notification inbox.
//!
//! Projection rows select work; complete retained event lineage and its current canonical object
//! authorize each returned revision. These candidates carry no dispatch, route, privacy, deletion,
//! or evidence-access grant. Any future delivery path must establish those authorities afresh.

#[cfg(test)]
mod tests;

use fss_core::{ContentDigest, EventHypothesis, EventId, EventState, RegionTree};
use fss_pack::{PACK_KIND_METADATA, PackReadBudget};
use fss_projection_store::{EventQueryFilter, ProjectionAnchor, ProjectionStore};
use fss_reference::alert::committed_reference_policy_action;
use fss_reference::policy::ReferencePolicyAction;
use fss_runtime::authority::AuthorityCx;

use super::StorageEngine;
use super::events::EventAdmission;
use crate::error::DaemonError;
use crate::notification_outbox::{DurableNotificationOutbox, NotificationCandidate};

/// Maximum event heads examined by one notification discovery page.
pub(crate) const MAX_NOTIFICATION_CANDIDATE_PAGE: usize = 32;
const MAX_EVENT_OBJECT_BYTES: u64 = 1024 * 1024;
const MAX_PAGE_HEAD_BYTES: u64 = MAX_NOTIFICATION_CANDIDATE_PAGE as u64 * MAX_EVENT_OBJECT_BYTES;

/// A retained current revision and the exact committed policy's notification affordance.
#[derive(Clone, Debug)]
pub(crate) struct VerifiedNotificationCandidate {
    pub(crate) candidate: NotificationCandidate,
    /// Initial inbox admission requires both corroboration and the exact PrepareAlert decision.
    /// Later revisions must still reach existing inbox entries when this is false, so a held or
    /// terminal successor cannot leave an older candidate apparently current.
    pub(crate) eligible_for_notification: bool,
}

/// One bounded traversal step over current event heads, verified at a single projection anchor.
#[derive(Clone, Debug)]
pub(crate) struct NotificationCandidatePage {
    pub(crate) anchor: ProjectionAnchor,
    pub(crate) entries: Vec<VerifiedNotificationCandidate>,
    /// Continue from this event ID even when entries is empty. None completes the sweep.
    pub(crate) next_cursor: Option<EventId>,
}

impl StorageEngine {
    /// Discovers current event revisions without publishing or preparing any external effect.
    ///
    /// The page limit bounds examined heads, including heads skipped by the commit watermark.
    /// Only revisions newer than `after_commit_sequence` incur retained lineage verification.
    /// The head-read budget is separate from admission's per-event lineage and history budgets;
    /// callers on the live ingest path should request one head per tick to bound gate occupancy.
    /// The cursor is lexicographic and remains useful across changes to the canonical anchor.
    ///
    /// A caller completing repeated sweeps must capture a high-water sequence at the START of
    /// each sweep and advance its watermark only to that captured sequence on completion. Using
    /// the final page's anchor instead would lose an update to an already traversed event ID.
    /// Restarting at cursor None and watermark zero safely rediscovers current committed events.
    /// An optional healthy outbox skips exact references it already retains; that skip is only
    /// deduplication, produces no returned candidate, and makes no fresh custody or validity
    /// claim. Unknown or changed heads always take the complete verification path.
    pub(crate) fn verified_notification_candidates(
        &self,
        after_event_id: Option<&EventId>,
        after_commit_sequence: u64,
        observed: Option<&DurableNotificationOutbox>,
        limit: usize,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<NotificationCandidatePage, DaemonError> {
        if limit == 0 || limit > MAX_NOTIFICATION_CANDIDATE_PAGE {
            return Err(invalid(
                "notification candidate page limit is outside 1..=32",
            ));
        }
        require_active(cx, tree)?;
        if observed.is_some_and(DurableNotificationOutbox::is_poisoned) {
            return Err(DaemonError::NotificationHistory(
                fss_runtime::effect_journal::EffectPersistenceError::Poisoned,
            ));
        }
        // Publication, forwarding and retirement share this gate. The final anchor fence also
        // rejects out-of-band projection drift; no partial page escapes a failed verification.
        let _guard = self
            .retention_gate
            .lock()
            .map_err(|_| DaemonError::LockPoisoned {
                component: "retention_gate",
            })?;
        let snapshot = self.projection.try_snapshot_latest()?;
        let anchor = snapshot.anchor();
        let selected = snapshot.query_events(
            &EventQueryFilter {
                after_event_id: after_event_id.cloned(),
                ..EventQueryFilter::default()
            },
            limit,
        );
        let head_budget = PackReadBudget::new(MAX_PAGE_HEAD_BYTES);
        let mut entries = Vec::with_capacity(selected.entries.len());
        for head in selected.entries {
            require_active(cx, tree)?;
            if head.committed_sequence <= after_commit_sequence {
                continue;
            }
            if observed
                .and_then(|outbox| outbox.entry_for_event(&head.event_id))
                .is_some_and(|entry| {
                    let known = &entry.latest;
                    known.event_id == head.event_id
                        && known.event_revision == head.revision
                        && known.event_digest == head.event_root
                        && known.commit_sequence == head.committed_sequence
                        && known.state == head.state
                })
            {
                // The inbox has this exact reference already. Do not return it as a newly
                // verified candidate or infer that its retained evidence remains readable.
                continue;
            }
            let event = self.read_notification_event(head.event_root, &head_budget)?;
            if event.event_id != head.event_id
                || event.revision != head.revision
                || event.state != head.state
                || event.revision_digest() != head.event_root
            {
                return Err(invalid(
                    "notification event head differs from its retained revision",
                ));
            }
            // Exact-revision admission checks every retained predecessor, canonical batch,
            // projection payload, sensor list and current canonical object revision. Only the
            // AlreadyCommitted result supplies a receipt; projection-only rows cannot enqueue.
            let receipt = match self.admit_event_revision(&event, &head.sensor_ids, cx, tree)? {
                EventAdmission::AlreadyCommitted(receipt) => receipt,
                EventAdmission::Append { .. } => {
                    return Err(invalid("notification event lacks canonical publication"));
                }
            };
            if receipt.commit_sequence != head.committed_sequence {
                return Err(invalid(
                    "notification event receipt differs from its selected commit",
                ));
            }
            let prepare_alert =
                committed_reference_policy_action(&event) == ReferencePolicyAction::PrepareAlert;
            let eligible_for_notification =
                event.state == EventState::Corroborated && prepare_alert;
            entries.push(VerifiedNotificationCandidate {
                candidate: NotificationCandidate {
                    event_id: event.event_id,
                    event_revision: event.revision,
                    event_digest: head.event_root,
                    decision_fingerprint: event.decision_path.fingerprint,
                    state: event.state,
                    prepare_alert,
                    commit_sequence: receipt.commit_sequence,
                    history_root: receipt.history_root,
                    state_root: receipt.authority_root,
                },
                eligible_for_notification,
            });
        }
        require_active(cx, tree)?;
        if self.projection.try_snapshot_latest()?.anchor() != anchor {
            return Err(invalid(
                "canonical head changed during notification candidate verification",
            ));
        }
        Ok(NotificationCandidatePage {
            anchor,
            entries,
            next_cursor: selected.next_cursor,
        })
    }

    fn read_notification_event(
        &self,
        digest: ContentDigest,
        budget: &PackReadBudget,
    ) -> Result<EventHypothesis, DaemonError> {
        let location = self
            .pack_store
            .lookup(&digest)?
            .ok_or_else(|| invalid("notification event metadata is unavailable"))?;
        if location.object_kind != PACK_KIND_METADATA || location.len > MAX_EVENT_OBJECT_BYTES {
            return Err(invalid(
                "notification event metadata exceeds its kind or byte bound",
            ));
        }
        let bytes = self
            .pack_store
            .read_verified_with_budget(&digest, budget)
            .map_err(|error| match error {
                fss_pack::PackError::ReadLimitExceeded { .. } => {
                    DaemonError::EventHistoryBudgetExhausted
                }
                other => other.into(),
            })?;
        EventHypothesis::from_revision_bytes(&bytes)
            .map_err(|_| invalid("retained notification event revision is invalid"))
    }
}

fn require_active(cx: &AuthorityCx, tree: &RegionTree) -> Result<(), DaemonError> {
    if cx.is_cancel_requested(tree)? {
        return Err(fss_projection_store::CombinerError::Cancelled.into());
    }
    Ok(())
}

fn invalid(detail: &str) -> DaemonError {
    DaemonError::InvalidConfig {
        detail: detail.to_owned(),
    }
}
