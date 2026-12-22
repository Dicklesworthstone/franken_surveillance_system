#![forbid(unsafe_code)]
//! Immutable, bounded live pages of retained notification references.

use std::sync::Arc;

use fss_core::{ErrorId, EventId};
use fss_ipc::{
    IpcResponse, MAX_NOTIFICATION_OUTBOX_PAGE_ENTRIES, NotificationOutboxPage,
    NotificationReviewEntry, NotificationReviewObservation, RequestContext,
};
use fss_runtime::effect_journal::{EffectJournalPin, EffectPersistenceError};

use super::{CAP_OBSERVE_STATUS, ControlPlaneShared, DaemonIpcHandlerAdapter, make_refused};
use crate::NotificationOutboxStatus;
use crate::error::DaemonError;
use crate::notification_outbox::{
    DurableNotificationOutbox, NotificationCandidate, NotificationOutboxSelection,
    NotificationOutboxSnapshot,
};
use crate::supervisor::DaemonSupervisor;

#[cfg(test)]
mod tests;

pub(super) enum PublishedNotificationOutbox {
    Unavailable {
        error_id: String,
    },
    Ready {
        index: Arc<NotificationOutboxSnapshot>,
        status: NotificationOutboxStatus,
    },
}

impl Default for PublishedNotificationOutbox {
    fn default() -> Self {
        Self::Unavailable {
            error_id: fss_core::ERR_OP_RECONCILIATION_REQUIRED_001.to_owned(),
        }
    }
}

impl DaemonSupervisor {
    /// Shares a complete immutable inventory after bounded recovery has updated its status.
    /// No physical journal is reopened and IPC readers receive no delivery authority.
    pub(crate) fn publish_notification_outbox_view(&self) {
        if let Some(shared) = &self.control_shared {
            shared.publish_notification_outbox(
                self.notification_outbox.as_ref(),
                self.notification_outbox_status(),
            );
        }
    }
}

impl ControlPlaneShared {
    /// Publishes references only. Unchanged journal heads share the same bounded index;
    /// changed heads share unchanged incident entries with existing readers.
    pub(crate) fn publish_notification_outbox(
        &self,
        outbox: Option<&DurableNotificationOutbox>,
        status: NotificationOutboxStatus,
    ) {
        let index = match outbox {
            Some(owner) => owner
                .retained_head()
                .and_then(|head| {
                    if let Ok(previous) = self.notification_snapshot.read()
                        && let PublishedNotificationOutbox::Ready { index, .. } = &*previous
                        && index.head == head
                    {
                        return Ok(Arc::clone(index));
                    }
                    owner.retained_snapshot().map(Arc::new)
                })
                .map_err(|error| {
                    DaemonError::NotificationHistory(error)
                        .error_id()
                        .to_owned()
                }),
            None => Err(status
                .refusal
                .clone()
                .unwrap_or_else(|| fss_core::ERR_OP_RECONCILIATION_REQUIRED_001.to_owned())),
        };
        let next = match index {
            Ok(index)
                if index.deployment_id == self.deployment_id
                    && index.deployment_root_digest == self.notification_root_digest
                    && index.contract_basis_digest
                        == fss_core::contract_basis::reference_contract_basis().basis_digest() =>
            {
                PublishedNotificationOutbox::Ready { index, status }
            }
            Ok(_) => PublishedNotificationOutbox::Unavailable {
                error_id: fss_ipc::ERR_IPC_HANDSHAKE_MISMATCH_001.to_owned(),
            },
            Err(error_id) => PublishedNotificationOutbox::Unavailable { error_id },
        };
        if let Ok(mut published) = self.notification_snapshot.write() {
            *published = next;
        }
    }
}

impl DaemonIpcHandlerAdapter {
    pub(super) fn notification_outbox_response(
        &self,
        ctx: &RequestContext,
        maximum: u32,
        after: Option<&EventId>,
        expected_head: Option<EffectJournalPin>,
        include_admissions: bool,
    ) -> IpcResponse {
        if ctx.is_cancelled() {
            return IpcResponse::Cancelled {
                request_id: ctx.request_id,
            };
        }
        if !ctx
            .granted_capabilities
            .iter()
            .any(|cap| cap == CAP_OBSERVE_STATUS)
        {
            return make_refused(
                ctx.request_id,
                fss_ipc::ERR_IPC_CAPABILITY_DENIED_001,
                "notification review requires CAP-OBSERVE-STATUS-001",
                false,
            );
        }
        let Ok(published) = self.shared.notification_snapshot.read() else {
            return make_refused(
                ctx.request_id,
                fss_ipc::ERR_IPC_WIRE_CORRUPT_001,
                "notification review snapshot unavailable",
                true,
            );
        };
        if ctx.is_cancelled() {
            return IpcResponse::Cancelled {
                request_id: ctx.request_id,
            };
        }
        let (index, status) = match &*published {
            PublishedNotificationOutbox::Unavailable { error_id } => {
                return make_refused(
                    ctx.request_id,
                    error_id,
                    "notification custody unavailable; capture continues; preserve custody for explicit recovery",
                    false,
                );
            }
            PublishedNotificationOutbox::Ready { index, status } => {
                (Arc::clone(index), status.clone())
            }
        };
        // Do not hold the publication lock while copying or validating a response page.
        drop(published);
        let response_page =
            page(&index, &status, maximum, after, expected_head).and_then(|(page, selection)| {
                let request_id = ctx.request_id;
                if !include_admissions {
                    return Ok(IpcResponse::NotificationOutbox { request_id, page });
                }
                let mut admissions = Vec::with_capacity(selection.entries().len());
                for entry in selection.entries() {
                    if ctx.is_cancelled() {
                        return Ok(IpcResponse::Cancelled { request_id });
                    }
                    let decision = match &entry.latest_standing {
                        Some(review) => review.live_counts().map_err(|_| PageRefusal::Invalid)?,
                        None => fss_ipc::NotificationAdmission::Unknown,
                    };
                    admissions.push(fss_ipc::NotificationAdmissionRow {
                        candidate_id: entry.candidate_id,
                        event_revision: entry.latest.event_revision,
                        event_digest: entry.latest.event_digest,
                        decision,
                    });
                }
                let page = fss_ipc::NotificationAdmissionPage {
                    inventory: page,
                    admissions,
                };
                page.validate().map_err(|_| PageRefusal::Invalid)?;
                Ok(IpcResponse::NotificationAdmissions { request_id, page })
            });
        if ctx.is_cancelled() {
            return IpcResponse::Cancelled {
                request_id: ctx.request_id,
            };
        }
        match response_page {
            Ok(response) => response,
            Err(PageRefusal::Stale) => make_refused(
                ctx.request_id,
                "ERR-PRECONDITION-STALE-001",
                "notification review cursor changed; start a new page without a cursor",
                false,
            ),
            Err(PageRefusal::Invalid) => make_refused(
                ctx.request_id,
                fss_ipc::ERR_IPC_WIRE_CORRUPT_001,
                "notification review page is outside its canonical bounds",
                false,
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PageRefusal {
    Stale,
    Invalid,
}

fn page(
    index: &NotificationOutboxSnapshot,
    status: &NotificationOutboxStatus,
    maximum: u32,
    after: Option<&EventId>,
    expected_head: Option<EffectJournalPin>,
) -> Result<(NotificationOutboxPage, NotificationOutboxSelection), PageRefusal> {
    let maximum = usize::try_from(maximum).map_err(|_| PageRefusal::Invalid)?;
    if maximum == 0 || maximum > MAX_NOTIFICATION_OUTBOX_PAGE_ENTRIES {
        return Err(PageRefusal::Invalid);
    }
    let selection = index
        .select(maximum, after, expected_head)
        .map_err(|error| match error {
            EffectPersistenceError::PinMismatch => PageRefusal::Stale,
            _ => PageRefusal::Invalid,
        })?;
    let entries = selection
        .entries()
        .iter()
        .map(|entry| {
            Ok(NotificationReviewEntry {
                candidate_id: entry.candidate_id,
                first: observation(&entry.first),
                latest: observation(&entry.latest),
                observed_revisions: u32::try_from(entry.observed_revisions)
                    .map_err(|_| PageRefusal::Invalid)?,
                recovered: entry.recovered,
            })
        })
        .collect::<Result<Vec<_>, PageRefusal>>()?;
    let page = NotificationOutboxPage {
        deployment_id: selection.deployment_id().to_owned(),
        contract_basis_digest: selection.contract_basis_digest(),
        head: selection.head(),
        total_entries: u32::try_from(selection.total_entries())
            .map_err(|_| PageRefusal::Invalid)?,
        review_required_entries: u32::try_from(selection.review_required_entries())
            .map_err(|_| PageRefusal::Invalid)?,
        entries,
        next_cursor: selection.next_cursor().cloned(),
        scanned_through_sequence: status.scanned_through_sequence,
        scan_in_progress: status.scan_in_progress,
        refusal: status
            .refusal
            .as_ref()
            .map(|code| ErrorId::parse(code.clone()))
            .transpose()
            .map_err(|_| PageRefusal::Invalid)?,
    };
    page.validate().map_err(|_| PageRefusal::Invalid)?;
    Ok((page, selection))
}

fn observation(candidate: &NotificationCandidate) -> NotificationReviewObservation {
    NotificationReviewObservation {
        event_id: candidate.event_id.clone(),
        event_revision: candidate.event_revision,
        event_digest: candidate.event_digest,
        decision_fingerprint: candidate.decision_fingerprint,
        state: candidate.state,
        prepare_alert: candidate.prepare_alert,
        commit_sequence: candidate.commit_sequence,
        history_root: candidate.history_root,
        state_root: candidate.state_root,
    }
}
