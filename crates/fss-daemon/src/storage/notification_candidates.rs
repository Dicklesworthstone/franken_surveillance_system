#![forbid(unsafe_code)]
//! Bounded discovery of canonically committed event revisions for the inert notification inbox.
//!
//! Projection rows select work; complete retained event lineage and its current canonical object
//! authorize each returned revision. These candidates carry no dispatch, route, privacy, deletion,
//! or evidence-access grant. Any future delivery path must establish those authorities afresh.

#[cfg(test)]
mod tests;

use fss_core::{ContentDigest, EventHypothesis, EventId, EventState, RegionTree};
use fss_pack::{PACK_KIND_METADATA, PackError, PackIoOperation, PackReadBudget};
use fss_projection_store::{EventQueryFilter, ProjectedEventSummary, ProjectionAnchor};
use fss_reference::{ReferencePolicyAction, committed_reference_policy_action};
use fss_runtime::authority::AuthorityCx;

use super::events::EventAdmission;
use super::{StorageCommitReceipt, StorageEngine};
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
    /// Only for a missing incident whose current head is no longer eligible.
    /// This historical reference must never be offered as a current head.
    pub(crate) missed_first: Option<NotificationCandidate>,
    /// Initial inbox admission requires both corroboration and the exact PrepareAlert decision.
    /// Later revisions must still reach existing inbox entries when this is false, so a held or
    /// terminal successor cannot leave an older candidate apparently current.
    pub(crate) eligible_for_notification: bool,
}

/// One selected head whose retained metadata could not be admitted. These fields identify
/// work to retry; they are not a verified event reference or notification candidate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct NotificationCandidateRefusal {
    pub(crate) event_id: EventId,
    pub(crate) commit_sequence: u64,
    pub(crate) error_id: String,
}

/// One bounded traversal step at a single projection anchor. Only candidate entries are verified;
/// refused selections remain diagnostics requiring a later retry.
#[derive(Clone, Debug)]
pub(crate) struct NotificationCandidatePage {
    pub(crate) anchor: ProjectionAnchor,
    pub(crate) entries: Vec<VerifiedNotificationCandidate>,
    /// At most one refusal per examined head. Successful entries still pass complete admission.
    pub(crate) refusals: Vec<NotificationCandidateRefusal>,
    /// Continue from this event ID even when entries is empty. None completes the sweep.
    pub(crate) next_cursor: Option<EventId>,
}

impl StorageEngine {
    /// A publication retry has already passed exact canonical admission. Its
    /// original receipt may predate the current head, including another
    /// revision in the same epoch. The projection can veto that retry here;
    /// it cannot supply a replacement observation or authorize an effect.
    pub(crate) fn notification_retry_is_current(
        &self,
        event: &EventHypothesis,
        receipt: &StorageCommitReceipt,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<bool, DaemonError> {
        require_active(cx, tree)?;
        let _guard = self
            .retention_gate
            .lock()
            .map_err(|_| DaemonError::LockPoisoned {
                component: "retention_gate",
            })?;
        require_active(cx, tree)?;
        let snapshot = self.projection.try_snapshot_latest()?;
        let head = snapshot
            .get_event(&event.event_id)
            .ok_or_else(|| invalid("notification retry lacks a current event head"))?;
        if head.event_id == event.event_id
            && head.revision > event.revision
            && head.committed_sequence > receipt.commit_sequence
        {
            return Ok(false);
        }
        if head.event_id != event.event_id
            || head.revision != event.revision
            || head.committed_sequence != receipt.commit_sequence
            || head.state != event.state
            || head.event_root != event.revision_digest()
        {
            return Err(invalid(
                "notification retry conflicts with the current event head",
            ));
        }
        Ok(true)
    }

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
    /// Head-local data/custody failures are reported without blocking later heads. A sweep
    /// containing any refusal must not advance its completed watermark. Cancellation, lost
    /// authority, shared storage failures and changed anchors still refuse the whole page.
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
        // rejects out-of-band projection drift; no partial page escapes a failed shared fence.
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
        let mut refusals = Vec::new();
        for head in selected.entries {
            require_active(cx, tree)?;
            if head.committed_sequence <= after_commit_sequence {
                continue;
            }
            let retained = observed.and_then(|outbox| outbox.entry_for_event(&head.event_id));
            if retained.is_some_and(|entry| {
                let known = &entry.latest;
                known.event_id == head.event_id
                    && known.event_revision == head.revision
                    && known.event_digest == head.event_root
                    && known.commit_sequence == head.committed_sequence
                    && known.state == head.state
            }) {
                // The inbox has this exact reference already. Do not return it as a newly
                // verified candidate or infer that its retained evidence remains readable.
                continue;
            }
            let missing = observed.is_some() && retained.is_none();
            match self.verify_notification_head(&head, &head_budget, missing, cx, tree) {
                Ok(entry) => entries.push(entry),
                Err(error) if is_head_local_refusal(&error) => {
                    refusals.push(NotificationCandidateRefusal {
                        event_id: head.event_id,
                        commit_sequence: head.committed_sequence,
                        error_id: error.error_id().to_owned(),
                    });
                }
                Err(error) => return Err(error),
            }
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
            refusals,
            next_cursor: selected.next_cursor,
        })
    }

    fn verify_notification_head(
        &self,
        head: &ProjectedEventSummary,
        budget: &PackReadBudget,
        missing: bool,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<VerifiedNotificationCandidate, DaemonError> {
        let event = self.read_notification_event(head.event_root, budget)?;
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
        let prepare_alert =
            committed_reference_policy_action(&event) == ReferencePolicyAction::PrepareAlert;
        let eligible_for_notification = event.state == EventState::Corroborated && prepare_alert;
        let (admission, prior) = self.admit_event_revision_with_predecessor(
            &event,
            &head.sensor_ids,
            cx,
            tree,
            |earlier| {
                missing
                    && !eligible_for_notification
                    && earlier.state == EventState::Corroborated
                    && committed_reference_policy_action(earlier)
                        == ReferencePolicyAction::PrepareAlert
            },
        )?;
        let receipt = match admission {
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
        let missed_first = prior.map(|earlier| {
            let digest = earlier.event.revision_digest();
            observation(earlier.event, digest, true, &earlier.receipt)
        });
        Ok(VerifiedNotificationCandidate {
            eligible_for_notification,
            missed_first,
            candidate: observation(event, head.event_root, prepare_alert, &receipt),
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

fn observation(
    event: EventHypothesis,
    digest: ContentDigest,
    prepare_alert: bool,
    receipt: &StorageCommitReceipt,
) -> NotificationCandidate {
    NotificationCandidate {
        event_id: event.event_id,
        event_revision: event.revision,
        event_digest: digest,
        decision_fingerprint: event.decision_path.fingerprint,
        state: event.state,
        prepare_alert,
        commit_sequence: receipt.commit_sequence,
        history_root: receipt.history_root,
        state_root: receipt.authority_root,
    }
}

/// Only failures confined to a selected event's content may be skipped for this sweep.
/// Admission also uses InvalidConfig for shared anchor divergence, so unknown messages
/// deliberately remain fatal instead of treating every configuration error as local data.
fn is_head_local_refusal(error: &DaemonError) -> bool {
    match error {
        DaemonError::Contract(_) | DaemonError::EventHistoryBudgetExhausted => true,
        DaemonError::InvalidConfig { detail } => matches!(
            detail.as_str(),
            "notification event metadata is unavailable"
                | "notification event metadata exceeds its kind or byte bound"
                | "retained notification event revision is invalid"
                | "notification event head differs from its retained revision"
                | "notification event lacks canonical publication"
                | "notification event receipt differs from its selected commit"
                | "invalid event revision"
                | "event lineage exceeds its verified revision bound"
                | "event successor has no committed genesis"
                | "event object identity is already occupied"
                | "event genesis violates lineage rules"
                | "event publication skips a revision or exceeds its lineage bound"
                | "event lineage has a missing revision"
                | "event lineage lacks canonical publication"
                | "event revision lacks canonical publication"
                | "retained event revision is invalid"
                | "event query revision differs from retained event"
                | "event projection payload has the wrong family"
                | "empty event lineage"
                | "event publication metadata differs from its complete lineage"
                | "event revision has no exact canonical delta"
                | "event revision publication is ambiguous"
                | "event head is not the current canonical publication"
                | "conflicting immutable event revision"
                | "committed event lineage violates revision or state rules"
                | "event successor violates immutable lineage rules"
                | "event revision metadata is unavailable"
                | "event revision metadata exceeds its kind or byte bound"
        ),
        DaemonError::Pack(
            PackError::UnsupportedDigestAlgorithm(_)
            | PackError::ObjectTooLarge { .. }
            | PackError::ReadLimitExceeded { .. }
            | PackError::MissingObject(_)
            | PackError::DigestMismatch { .. }
            | PackError::CrcMismatch { .. }
            | PackError::CorruptPack { .. }
            | PackError::Canonical(_)
            | PackError::EvidenceDeleted { .. }
            | PackError::CryptoAuthFailed { .. }
            | PackError::CryptoKeyErased { .. }
            | PackError::CryptoKeyNotFound { .. }
            | PackError::CryptoFormat { .. }
            | PackError::ArchiveIntegrity { .. }
            | PackError::ArchiveMissing { .. },
        ) => true,
        DaemonError::Pack(PackError::Io {
            operation: PackIoOperation::Open | PackIoOperation::Metadata | PackIoOperation::Read,
            kind:
                std::io::ErrorKind::NotFound
                | std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::PermissionDenied
                | std::io::ErrorKind::InvalidData,
            ..
        }) => true,
        _ => false,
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
