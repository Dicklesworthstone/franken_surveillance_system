#![forbid(unsafe_code)]
//! Match latest retained observations across bounded, pinned live IPC pages.

use std::path::Path;

use fss_core::{EventId, PrincipalId};
use fss_ipc::{
    MAX_NOTIFICATION_OUTBOX_PAGE_ENTRIES, MAX_NOTIFICATION_OUTBOX_TOTAL_ENTRIES,
    NotificationAdmission, NotificationAdmissionPage, NotificationReviewEntry,
};
use fss_runtime::effect_journal::EffectJournalPin;

use super::{Scope, codec};
use crate::control_client::{
    connect_notification_query, invalid_notification_reply, request_admission_page,
};
use crate::error::DaemonError;

#[cfg(test)]
mod tests;

/// Selection over the latest retained decision, never a delivery or severity claim.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LiveAdmissionFilter {
    /// Review-eligible incidents with an urgent hold, even if another rule queued.
    Attention,
    /// Review-eligible incidents with no recorded evaluation.
    Unknown,
    /// Any missing revisions, withheld latest event or decision other than all queued.
    GapsAndHolds,
}

impl LiveAdmissionFilter {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Attention => "attention",
            Self::Unknown => "unknown",
            Self::GapsAndHolds => "gaps-and-holds",
        }
    }
}

#[derive(Debug)]
pub(super) struct FilterSummary {
    pub filter: LiveAdmissionFilter,
    pub matched: u32,
    pub skipped: u32,
    pub attention: u32,
    pub unknown: u32,
    pub gaps: u32,
    pub pages: u32,
}

impl FilterSummary {
    fn include(
        &mut self,
        entry: &NotificationReviewEntry,
        decision: NotificationAdmission,
    ) -> bool {
        let eligible = entry.latest.is_review_required();
        let gap = entry.latest.event_revision > u64::from(entry.observed_revisions);
        let attention = eligible && super::admission::needs_attention(decision);
        let unknown = eligible && !matches!(decision, NotificationAdmission::Evaluated(_));
        self.attention += u32::from(attention);
        self.unknown += u32::from(unknown);
        self.gaps += u32::from(gap);
        match self.filter {
            LiveAdmissionFilter::Attention => attention,
            LiveAdmissionFilter::Unknown => unknown,
            LiveAdmissionFilter::GapsAndHolds => {
                gap || !eligible
                    || !matches!(decision, NotificationAdmission::Evaluated(counts)
                    if counts[0] > 0 && counts[1..].iter().all(|&n| n == 0))
            }
        }
    }
}

/// One bounded page plus counts over the complete retained inventory at its exact head.
#[derive(Debug)]
pub struct FilteredAdmissions {
    pub(super) page: NotificationAdmissionPage,
    pub(super) summary: FilterSummary,
}

/// Use one authenticated connection with the normal admission capability. Return
/// `None` for a stale selection (a nonmatching cursor or conflicting recovery
/// refusals at the same head). No offline fallback.
pub fn query_filtered_admissions(
    deployment_root: &Path,
    site_id_override: Option<&str>,
    principal: PrincipalId,
    filter: LiveAdmissionFilter,
    maximum: u32,
    after: Option<&EventId>,
    expected: Option<EffectJournalPin>,
) -> Result<Option<FilteredAdmissions>, DaemonError> {
    let (descriptor, mut client) = connect_notification_query(
        deployment_root,
        site_id_override,
        principal,
        maximum,
        after,
        expected,
    )?;
    let scope = Scope {
        deployment_id: descriptor.site_id.clone(),
        root_digest: client.handshake().deployment_root_digest,
        basis_digest: descriptor.contract_basis_digest,
    };
    collect(&scope, filter, maximum, after, expected, |cursor, pin| {
        request_admission_page(
            &mut client,
            &descriptor,
            MAX_NOTIFICATION_OUTBOX_PAGE_ENTRIES as u32,
            cursor,
            pin,
        )
    })
}

// Read through the final page even when the requested output is full. The cursor
// selects matches, not IPC pages. An invalid suffix must withhold every result.
fn collect(
    scope: &Scope,
    filter: LiveAdmissionFilter,
    maximum: u32,
    after: Option<&EventId>,
    expected: Option<EffectJournalPin>,
    mut read: impl FnMut(
        Option<&EventId>,
        Option<EffectJournalPin>,
    ) -> Result<NotificationAdmissionPage, DaemonError>,
) -> Result<Option<FilteredAdmissions>, DaemonError> {
    fss_ipc::notification_outbox::validate_query(maximum, after, expected)?;
    let mut summary = FilterSummary {
        filter,
        matched: 0,
        skipped: 0,
        attention: 0,
        unknown: 0,
        gaps: 0,
        pages: 0,
    };
    let mut entries = Vec::with_capacity(maximum as usize);
    let mut admissions = Vec::with_capacity(maximum as usize);
    let mut started = after.is_none();
    let mut seen = 0;
    let mut eligible = 0;
    let mut observations = 0_u64;
    let mut cursor = None;
    let mut pin = expected;
    let mut totals = None;
    let mut refusal = None;
    let mut scanning = false;
    let mut scanned_through = u64::MAX;
    const PAGE: u32 = MAX_NOTIFICATION_OUTBOX_PAGE_ENTRIES as u32;
    for _ in 0..MAX_NOTIFICATION_OUTBOX_TOTAL_ENTRIES.div_ceil(PAGE) {
        let response = read(cursor.as_ref(), pin)?;
        response
            .validate()
            .map_err(|_| invalid_notification_reply())?;
        let mut inventory = response.inventory;
        let counts = (inventory.total_entries, inventory.review_required_entries);
        if inventory.deployment_id != scope.deployment_id
            || inventory.contract_basis_digest != scope.basis_digest
            || pin.is_some_and(|p| p != inventory.head)
            || totals.is_some_and(|t| t != counts)
            || inventory.entries.len()
                != (inventory.total_entries.saturating_sub(seen)).min(PAGE) as usize
            || inventory.entries.first().is_some_and(|first| {
                cursor
                    .as_ref()
                    .is_some_and(|id| first.latest.event_id <= *id)
            })
        {
            return Err(invalid_notification_reply());
        }
        totals = Some(counts);
        pin = Some(inventory.head);
        summary.pages += 1;
        // Canonical sweep progress can advance independently of the retained head.
        // Report the weakest coverage and keep any refusal observed during the scan.
        scanning |= inventory.scan_in_progress;
        scanned_through = scanned_through.min(inventory.scanned_through_sequence);
        if let Some(id) = inventory.refusal.take() {
            if refusal.as_ref().is_some_and(|prior| prior != &id) {
                // Both pages can be authentic. A single summary cannot
                // represent two different failures, so require a fresh read.
                return Ok(None);
            }
            refusal = Some(id);
        }
        for (entry, admission) in inventory.entries.drain(..).zip(response.admissions) {
            let id = &entry.latest.event_id;
            // Event order is strict across pages. Re-derive the stable ID so a
            // candidate cannot be repeated or reassigned at a page boundary.
            if codec::candidate_id(scope, id).map_err(|_| invalid_notification_reply())?
                != entry.candidate_id
            {
                return Err(invalid_notification_reply());
            }
            seen += 1;
            eligible += u32::from(entry.latest.is_review_required());
            observations += u64::from(entry.observed_revisions);
            if !summary.include(&entry, admission.decision) {
                continue;
            }
            summary.matched += 1;
            if !started {
                summary.skipped += 1;
                started = after == Some(id);
            } else if entries.len() < maximum as usize {
                entries.push(entry);
                admissions.push(admission);
            }
        }
        if inventory.next_cursor.is_some() != (seen < inventory.total_entries) {
            return Err(invalid_notification_reply());
        }
        if inventory.next_cursor.is_some() {
            cursor = inventory.next_cursor;
            continue;
        }
        if seen != inventory.total_entries
            || eligible != inventory.review_required_entries
            || observations + 1 != inventory.head.sequence
        {
            return Err(invalid_notification_reply());
        }
        if !started {
            return Ok(None);
        }
        if summary.skipped + (entries.len() as u32) < summary.matched {
            inventory.next_cursor = entries.last().map(|entry| entry.latest.event_id.clone());
        }
        inventory.entries = entries;
        inventory.refusal = refusal;
        inventory.scan_in_progress = scanning;
        inventory.scanned_through_sequence = scanned_through;
        let page = NotificationAdmissionPage {
            inventory,
            admissions,
        };
        page.validate().map_err(|_| invalid_notification_reply())?;
        return Ok(Some(FilteredAdmissions { page, summary }));
    }
    Err(invalid_notification_reply())
}
