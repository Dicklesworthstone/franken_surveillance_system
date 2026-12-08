#![forbid(unsafe_code)]
//! Incremental recovery of inert notification review work from canonical event history.
//!
//! Semantic plane: "authority".

use fss_core::{EventHypothesis, EventId};
use fss_reference::{ReferencePolicyAction, committed_reference_policy_action};
use fss_runtime::effect_journal::EffectPersistenceError;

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
    pub(crate) sweep_had_refusal: bool,
    pub(crate) refusal: Option<String>,
}

/// Inert review backlog and recovery progress, without notification effect authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NotificationOutboxStatus {
    /// `ready`, `poisoned` after a live custody failure, or `quarantined` after open failed.
    pub custody_state: &'static str,
    /// All retained incident identities, including withheld and terminal entries.
    /// Unknown while custody is quarantined or poisoned; never implies an empty backlog.
    pub retained_entries: Option<usize>,
    /// Entries whose last observed event was corroborated with a PrepareAlert decision.
    /// Unknown while custody is quarantined or poisoned.
    pub review_required_entries: Option<usize>,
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
        let retained_entries = self
            .retained_entries
            .map_or_else(|| "null".to_owned(), |count| count.to_string());
        let review_required_entries = self
            .review_required_entries
            .map_or_else(|| "null".to_owned(), |count| count.to_string());
        format!(
            concat!(
                "{{\"custody_state\":\"{}\",\"retained_entries\":{},\"review_required_entries\":{},",
                "\"scanned_through_sequence\":{},\"scan_in_progress\":{},\"refusal\":{},",
                "\"dispatch_authority\":false,\"exact_current_event_revalidation_required\":true}}"
            ),
            self.custody_state,
            retained_entries,
            review_required_entries,
            self.scanned_through_sequence,
            self.scan_in_progress,
            refusal,
        )
    }
}

impl DaemonSupervisor {
    /// Inspects the live standing alert rule evaluator without stopping the daemon.
    #[must_use]
    pub fn standing_alerts(&self) -> &crate::standing_alerts::StandingAlertEngine {
        &self.standing_alerts
    }

    /// Drains admitted live standing alert intents queued since the previous drain without
    /// stopping the daemon.
    pub fn drain_pending_standing_alerts(
        &mut self,
    ) -> Vec<crate::standing_alerts::StandingAlertIntent> {
        self.standing_alerts.drain_pending()
    }

    /// Records the delivery outcome (`Delivered`, `Indeterminate`, or `FailedBeforeSend`) for a
    /// standing alert rule, updating its circuit breaker while keeping `Indeterminate` dedup keys.
    pub fn record_standing_alert_outcome(
        &mut self,
        rule_id: &str,
        outcome: crate::standing_alerts::StandingDeliveryOutcome,
    ) {
        self.standing_alerts
            .record_outcome(rule_id, outcome, self.last_now_ns);
    }

    /// Inspects retained notification references while this supervisor owns their custody.
    /// Unlike offline inspection this does not reopen files or compete for custody locks.
    pub fn notification_outbox(
        &self,
        maximum: usize,
    ) -> Result<NotificationOutboxReport, DaemonError> {
        self.notification_outbox
            .as_ref()
            .ok_or_else(|| unavailable_error(self.notification_outbox_open_error.as_ref()))?
            .inspect(maximum)
            .map_err(DaemonError::NotificationHistory)
    }

    /// Reports recovery progress separately from source capture and notification delivery.
    #[must_use]
    pub fn notification_outbox_status(&self) -> NotificationOutboxStatus {
        let (custody_state, retained_entries, review_required_entries) =
            match &self.notification_outbox {
                Some(outbox) if !outbox.is_poisoned() => (
                    "ready",
                    Some(outbox.len()),
                    Some(outbox.review_required_count()),
                ),
                Some(_) => ("poisoned", None, None),
                None => ("quarantined", None, None),
            };
        NotificationOutboxStatus {
            custody_state,
            retained_entries,
            review_required_entries,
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
        if !self.standing_alerts.rules().is_empty() {
            let _ = self.standing_alerts.evaluate_and_enqueue(
                event,
                receipt.authority_root,
                event.revision_digest(),
                self.last_now_ns,
            );
        }
        let Some(outbox) = self.notification_outbox.as_mut() else {
            let error = unavailable_error(self.notification_outbox_open_error.as_ref());
            self.record_notification_refusal(&error);
            return;
        };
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
        if !candidate.is_review_required() && outbox.entry_for_event(&event.event_id).is_none() {
            return;
        }
        if let Err(error) = outbox.observe(candidate) {
            // Revisit the whole unfinished suffix. An exact older publication retry can
            // expose a missing candidate below the last completed watermark as well.
            self.notification_scan.completed_through = self
                .notification_scan
                .completed_through
                .min(receipt.commit_sequence.saturating_sub(1));
            self.notification_scan.cursor = None;
            self.notification_scan.sweep_started_at = None;
            self.notification_scan.sweep_had_refusal = false;
            self.record_notification_refusal(&DaemonError::NotificationHistory(error));
        }
    }

    /// Reconciles at most one current event head. Expensive proof work is skipped for an
    /// exact already-retained observation; changed or unknown heads use canonical admission.
    /// Head-local failures allow later heads to recover, but withhold the completed watermark
    /// until a fully clean sweep. Shared failures leave the cursor/watermark in place.
    pub(crate) fn catch_up_notification_outbox(&mut self) -> Result<(), DaemonError> {
        let result = self.catch_up_notification_outbox_inner();
        if let Err(error) = &result {
            self.record_notification_refusal(error);
        }
        result
    }

    fn catch_up_notification_outbox_inner(&mut self) -> Result<(), DaemonError> {
        let outbox = self
            .notification_outbox
            .as_mut()
            .ok_or_else(|| unavailable_error(self.notification_outbox_open_error.as_ref()))?;
        if outbox.is_poisoned() {
            return Err(DaemonError::NotificationHistory(
                EffectPersistenceError::Poisoned,
            ));
        }
        if self.notification_scan.sweep_started_at.is_none() {
            let sequence = self.storage.head_snapshot()?.commit_sequence;
            if sequence <= self.notification_scan.completed_through {
                return Ok(());
            }
            self.notification_scan.sweep_started_at = Some(sequence);
            self.notification_scan.sweep_had_refusal = false;
        }
        let page = self.storage.verified_notification_candidates(
            self.notification_scan.cursor.as_ref(),
            self.notification_scan.completed_through,
            Some(outbox),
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
                || outbox.entry_for_event(&entry.candidate.event_id).is_some()
            {
                outbox
                    .observe(entry.candidate)
                    .map_err(DaemonError::NotificationHistory)?;
            }
        }
        if let Some(refusal) = page.refusals.first() {
            self.notification_scan.sweep_had_refusal = true;
            self.notification_scan
                .refusal
                .get_or_insert_with(|| refusal.error_id.clone());
        }
        // Advance only after every selected observation is durable. A crash before this
        // process-local cursor update is harmless because observation replay is idempotent.
        self.notification_scan.cursor = page.next_cursor;
        if self.notification_scan.cursor.is_none() {
            // Do not use the final page's anchor: an earlier event ID can change while
            // later pages are being examined. Such updates belong to the next sweep.
            if let Some(start_sequence) = self.notification_scan.sweep_started_at.take()
                && !self.notification_scan.sweep_had_refusal
            {
                self.notification_scan.completed_through = start_sequence;
                self.notification_scan.refusal = None;
            }
            // A refused incident is retried from the unchanged watermark on the next
            // sweep; successfully retained references deduplicate without new proof reads.
            self.notification_scan.sweep_had_refusal = false;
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

fn unavailable_error(error: Option<&EffectPersistenceError>) -> DaemonError {
    DaemonError::NotificationHistory(error.cloned().unwrap_or(
        EffectPersistenceError::InvalidHistory("notification outbox owner is unavailable"),
    ))
}
