#![forbid(unsafe_code)]
//! Partial progress remains visible even when a later candidate or shared owner refuses.

use fss_core::EffectState;
use fss_daemon::escape_json;
use fss_daemon::notification_delivery::{
    NativeNotificationBatchPlan, NativeNotificationDispatch, NativeNotificationError,
    NativeNotificationStatus,
};

use super::super::optional_text;

pub(super) struct Refusal {
    pub(super) error_id: String,
    pub(super) detail: String,
}

impl From<NativeNotificationError> for Refusal {
    fn from(error: NativeNotificationError) -> Self {
        Self {
            error_id: error.error_id().to_owned(),
            detail: error.to_string(),
        }
    }
}

impl Refusal {
    fn to_json(&self) -> String {
        format!(
            "{{\"error_id\":\"{}\",\"detail\":\"{}\"}}",
            escape_json(&self.error_id),
            escape_json(&self.detail),
        )
    }
}

#[allow(clippy::large_enum_variant)]
pub(super) enum EntryProgress {
    Ineligible,
    Ready(Option<NativeNotificationStatus>),
    AlreadyAttempted(NativeNotificationStatus),
    Dispatched(NativeNotificationDispatch),
    Refused {
        refusal: Refusal,
        retained: Option<NativeNotificationStatus>,
        status_refusal: Option<String>,
    },
}

impl EntryProgress {
    pub(super) fn retained(&self) -> Option<&NativeNotificationStatus> {
        match self {
            Self::Ineligible => None,
            Self::Ready(status)
            | Self::Refused {
                retained: status, ..
            } => status.as_ref(),
            Self::AlreadyAttempted(status) => Some(status),
            Self::Dispatched(report) => Some(&report.status),
        }
    }

    fn disposition(&self, dispatch: bool) -> &'static str {
        match self {
            Self::Ineligible => "candidate_refused",
            Self::Ready(_) if dispatch => "not_attempted",
            Self::Ready(Some(_)) => "prepared",
            Self::Ready(None) => "ready",
            Self::AlreadyAttempted(_) => "already_attempted",
            Self::Dispatched(_) => "attempted",
            Self::Refused { .. } => "refused",
        }
    }

    fn succeeded(&self, dispatch: bool) -> bool {
        match self {
            Self::Ineligible | Self::Refused { .. } => false,
            Self::Ready(_) => !dispatch,
            Self::AlreadyAttempted(status) => {
                !dispatch
                    || status.operation.state == EffectState::AdapterAccepted
                    || status.verified_delivery()
            }
            Self::Dispatched(report) => {
                report.transport_error.is_none()
                    && report.status.operation.state == EffectState::AdapterAccepted
            }
        }
    }
}

pub(in crate::alert_cli) struct OutboxOutcome {
    pub(super) plan: NativeNotificationBatchPlan,
    pub(super) entries: Vec<EntryProgress>,
    pub(super) dispatch: bool,
    pub(super) refusal: Option<Refusal>,
}

impl OutboxOutcome {
    pub(super) fn new(plan: NativeNotificationBatchPlan, dispatch: bool) -> Self {
        let entries = plan
            .entries()
            .iter()
            .map(|entry| {
                if entry.plan().is_some() {
                    EntryProgress::Ready(None)
                } else {
                    EntryProgress::Ineligible
                }
            })
            .collect();
        Self {
            plan,
            entries,
            dispatch,
            refusal: None,
        }
    }

    pub(in crate::alert_cli) fn command_succeeded(&self) -> bool {
        self.refusal.is_none()
            && self
                .entries
                .iter()
                .all(|entry| entry.succeeded(self.dispatch))
    }

    pub(in crate::alert_cli) fn to_json(&self) -> String {
        let entries = self
            .entries
            .iter()
            .zip(self.plan.entries())
            .map(|(result, entry)| {
                let (refusal, status_refusal) = match result {
                    EntryProgress::Refused {
                        refusal,
                        status_refusal,
                        ..
                    } => (refusal.to_json(), optional_text(status_refusal.as_deref())),
                    _ => ("null".to_owned(), "null".to_owned()),
                };
                let dispatch = match result {
                    EntryProgress::Dispatched(report) => report.to_json(),
                    _ => "null".to_owned(),
                };
                format!(
                    concat!(
                        "{{\"event_id\":\"{}\",\"operation_id\":{},\"disposition\":\"{}\",",
                        "\"status\":{},\"dispatch\":{},\"refusal\":{},\"status_refusal\":{}}}"
                    ),
                    escape_json(entry.candidate().latest.event_id.as_str()),
                    optional_text(entry.plan().map(|plan| plan.operation_id().as_str())),
                    result.disposition(self.dispatch),
                    result
                        .retained()
                        .map_or_else(|| "null".to_owned(), NativeNotificationStatus::to_json),
                    dispatch,
                    refusal,
                    status_refusal,
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        format!(
            concat!(
                "{{\"schema\":\"fss.daemon_native_notification_batch_result.v1\",",
                "\"plan\":{},\"execution_requested\":{},\"results\":[{}],",
                "\"batch_refusal\":{},\"automatic_dispatch\":false,\"automatic_retry\":false,",
                "\"provider_delivery_verified\":false}}"
            ),
            self.plan.to_json(),
            self.dispatch,
            entries,
            self.refusal
                .as_ref()
                .map_or_else(|| "null".to_owned(), Refusal::to_json),
        )
    }

    pub(in crate::alert_cli) fn text(&self) -> String {
        let selection = self.plan.selection();
        let mut text = format!(
            concat!(
                "Native alert outbox {}\nDestination: {}\n",
                "Target: {}\nSecret handle: {}\nTLS SPKI pin: {}\n",
                "Per-attempt timeout: {} ms\nMaximum transport budget: {} ms\n",
                "Selected incidents: {} of {} (examined bound {})\n",
                "Current eligible plans: {}\nOutbox head: {} / {}\nApproval: {}\n"
            ),
            if self.dispatch { "dispatch" } else { "preview" },
            self.plan.route().endpoint_url(),
            self.plan.route().target().target_id,
            self.plan.route().secret_id().as_str(),
            self.plan.route().pin_spki().to_text(),
            self.plan.route().timeout().as_millis(),
            self.plan.maximum_transport_budget_ms(),
            self.entries.len(),
            selection.total_entries(),
            selection.maximum(),
            self.plan.eligible_count(),
            selection.head().sequence,
            selection.head().root.to_text(),
            self.plan.approval_digest().to_text(),
        );
        for (result, entry) in self.entries.iter().zip(self.plan.entries()) {
            text.push_str(&format!(
                "{}: {}",
                entry.candidate().latest.event_id.as_str(),
                result.disposition(self.dispatch)
            ));
            if let Some(status) = result.retained() {
                text.push_str(&format!(
                    " ({}, {})",
                    status.operation.intent.operation_id.as_str(),
                    status.operation.state.as_str()
                ));
            }
            if let Some(refusal) = entry.refusal() {
                text.push_str(&format!("; {}", refusal.as_str()));
            }
            if let EntryProgress::Refused { refusal, .. } = result {
                text.push_str(&format!("; {}: {}", refusal.error_id, refusal.detail));
            }
            if let EntryProgress::Dispatched(report) = result
                && let Some(error) = report.transport_error
            {
                text.push_str(&format!("; transport: {error}"));
            }
            text.push('\n');
        }
        if let Some(refusal) = &self.refusal {
            text.push_str(&format!(
                "Batch stopped: {}: {}\n",
                refusal.error_id, refusal.detail
            ));
        }
        if let Some(cursor) = selection.next_cursor() {
            text.push_str(&format!(
                "Next page: --after-event-id {} --head-sequence {} --head-root {}\n",
                cursor.as_str(),
                selection.head().sequence,
                selection.head().root.to_text()
            ));
        }
        text.push_str("Repeat the identical approved page to resume remaining unattempted incidents. Already attempted operations are never resent.\nRelay acceptance does not establish delivery or operator acknowledgement.\n");
        text
    }
}
