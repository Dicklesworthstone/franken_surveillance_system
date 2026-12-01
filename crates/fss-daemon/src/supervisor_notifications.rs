#![forbid(unsafe_code)]
//! Incremental recovery of inert notification review work from canonical event history.
//!
//! Semantic plane: "authority".

use fss_core::{EventHypothesis, EventId};
use fss_reference::alert::committed_reference_policy_action;
use fss_reference::policy::ReferencePolicyAction;

use crate::error::DaemonError;
use crate::notification_outbox::{NotificationCandidate, NotificationOutboxReport};
use crate::storage::StorageCommitReceipt;
use crate::supervisor::DaemonSupervisor;
use crate::telemetry::escape_json;

#[cfg(test)]
mod tests;

/// Progress of a bounded event-ID sweep. This cursor is deliberately process-local: after
/// restart the canonical inventory is revisited and durable candidate commitments deduplicate.
#[derive(Debug, Default)]
pub(crate) struct NotificationScanState {
    pub(crate) cursor: Option<EventId>,
    pub(crate) completed_through: u64,
    pub(crate) sweep_started_at: Option<u64>,
    pub(crate) refusal: Option<String>,
}

/// Inert review backlog and recovery progress, without notification effect authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NotificationOutboxStatus {
    /// All retained incident identities, including withheld and terminal entries.
    pub retained_entries: usize,
    /// Entries whose last observed event was corroborated with a PrepareAlert decision.
    pub review_required_entries: usize,
    /// Canonical sequence at the start of the last fully completed inventory sweep.
    pub scanned_through_sequence: u64,
    /// Whether further event-ID pages remain in the current sweep.
    pub scan_in_progress: bool,
    /// Stable error identity preventing complete recovery or a durable observation.
    /// This is not a claim that canonical event publication failed.
    pub refusal: Option<String>,
}

impl NotificationOutboxStatus {
    /// Bounded secret-free diagnostic projection. Every count concerns retained observations.
    #[must_use]
    pub fn to_json(&self) -> String {
        let refusal = self.refusal.as_deref().map_or_else(
            || "null".to_owned(),
            |error| format!("\"{}\"", escape_json(error)),
        );
        format!(
            concat!(
                "{{\"retained_entries\":{},\"review_required_entries\":{},",
                "\"scanned_through_sequence\":{},\"scan_in_progress\":{},\"refusal\":{},",
                "\"dispatch_authority\":false,\"exact_current_event_revalidation_required\":true}}"
            ),
            self.retained_entries,
            self.review_required_entries,
            self.scanned_through_sequence,
            self.scan_in_progress,
            refusal,
        )
    }
}

impl DaemonSupervisor {
    /// Inspects retained notification references while this supervisor owns their custody.
    /// Unlike offline inspection this does not reopen files or compete for custody locks.
    pub fn notification_outbox(
        &self,
        maximum: usize,
    ) -> Result<NotificationOutboxReport, DaemonError> {
        self.notification_outbox
            .inspect(maximum)
            .map_err(DaemonError::NotificationHistory)
    }

    /// Reports recovery progress separately from source capture and notification delivery.
    #[must_use]
    pub fn notification_outbox_status(&self) -> NotificationOutboxStatus {
        NotificationOutboxStatus {
            retained_entries: self.notification_outbox.len(),
            review_required_entries: self.notification_outbox.review_required_count(),
            scanned_through_sequence: self.notification_scan.completed_through,
            scan_in_progress: self.notification_scan.sweep_started_at.is_some(),
            refusal: self.notification_scan.refusal.clone(),
        }
    }

    /// Called only after canonical publication returns the exact event commit receipt.
    /// A second custody failure must not retract or misreport that successful publication.
    pub(crate) fn observe_committed_notification(
        &mut self,
        event: &EventHypothesis,
        receipt: &StorageCommitReceipt,
    ) {
        let candidate = NotificationCandidate {
            event_id: event.event_id.clone(),
            event_revision: event.revision,
            event_digest: event.revision_digest(),
            decision_fingerprint: event.decision_path.fingerprint,
            state: event.state,
            prepare_alert: committed_reference_policy_action(event)
                == ReferencePolicyAction::PrepareAlert,
            commit_sequence: receipt.commit_sequence,
            history_root: receipt.history_root,
            state_root: receipt.authority_root,
        };
        if !candidate.is_review_required()
            && self
                .notification_outbox
                .entry_for_event(&event.event_id)
                .is_none()
        {
            return;
        }
        if let Err(error) = self.notification_outbox.observe(candidate) {
            // Revisit the whole unfinished suffix. An exact older publication retry can
            // expose a missing candidate below the last completed watermark as well.
            self.notification_scan.completed_through = self
                .notification_scan
                .completed_through
                .min(receipt.commit_sequence.saturating_sub(1));
            self.notification_scan.cursor = None;
            self.notification_scan.sweep_started_at = None;
            self.record_notification_refusal(&DaemonError::NotificationHistory(error));
        }
    }

    /// Reconciles at most one current event head. Expensive proof work is skipped for an
    /// exact already-retained observation; changed or unknown heads use canonical admission.
    /// Errors leave the cursor/watermark in place and remain visible while capture continues.
    pub(crate) fn catch_up_notification_outbox(&mut self) -> Result<(), DaemonError> {
        let result = self.catch_up_notification_outbox_inner();
        if let Err(error) = &result {
            self.record_notification_refusal(error);
        }
        result
    }

    fn catch_up_notification_outbox_inner(&mut self) -> Result<(), DaemonError> {
        if self.notification_outbox.is_poisoned() {
            return Err(DaemonError::NotificationHistory(
                fss_runtime::effect_journal::EffectPersistenceError::Poisoned,
            ));
        }
        if self.notification_scan.sweep_started_at.is_none() {
            let sequence = self.storage.head_snapshot()?.commit_sequence;
            if sequence <= self.notification_scan.completed_through {
                return Ok(());
            }
            self.notification_scan.sweep_started_at = Some(sequence);
        }
        let page = self.storage.verified_notification_candidates(
            self.notification_scan.cursor.as_ref(),
            self.notification_scan.completed_through,
            Some(&self.notification_outbox),
            1,
            self.regions.storage_ledger_cx(),
            self.regions.region_tree(),
        )?;
        if self
            .notification_scan
            .sweep_started_at
            .is_some_and(|start| page.anchor.commit_sequence < start)
        {
            return Err(DaemonError::InvalidConfig {
                detail: "notification recovery snapshot predates the active sweep".into(),
            });
        }
        for entry in page.entries {
            if entry.eligible_for_notification
                || self
                    .notification_outbox
                    .entry_for_event(&entry.candidate.event_id)
                    .is_some()
            {
                self.notification_outbox
                    .observe(entry.candidate)
                    .map_err(DaemonError::NotificationHistory)?;
            }
        }
        // Advance only after every selected observation is durable. A crash before this
        // process-local cursor update is harmless because observation replay is idempotent.
        self.notification_scan.cursor = page.next_cursor;
        if self.notification_scan.cursor.is_none() {
            // Do not use the final page's anchor: an earlier event ID can change while
            // later pages are being examined. Such updates belong to the next sweep.
            if let Some(start_sequence) = self.notification_scan.sweep_started_at.take() {
                self.notification_scan.completed_through = start_sequence;
            }
            self.notification_scan.refusal = None;
        }
        Ok(())
    }

    fn record_notification_refusal(&mut self, error: &DaemonError) {
        // This failure does not commit canonical history. Keep it in telemetry rather
        // than attaching a synthetic delta to the latest head: event receipts from a
        // successfully published batch may still be awaiting ordered announcement.
        self.notification_scan.refusal = Some(error.error_id().to_owned());
    }
}
