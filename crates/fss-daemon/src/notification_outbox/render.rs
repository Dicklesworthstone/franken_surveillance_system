#![forbid(unsafe_code)]
//! Operator rendering for immutable live notification review pages.

use std::fmt::Write;

use fss_ipc::{NotificationOutboxPage, NotificationReviewObservation};

use super::NotificationCandidate;
use crate::telemetry::escape_json;

/// Renders a validated live review page without implying evidence or dispatch authority.
#[must_use]
pub fn render_notification_outbox_page_json(page: &NotificationOutboxPage) -> String {
    let entries = page.entries.iter().map(|entry| {
        format!(
            "{{\"candidate_id\":\"{}\",\"observed_revisions\":{},\"recovered\":{},\"first\":{},\"latest\":{}}}",
            entry.candidate_id.to_text(), entry.observed_revisions, entry.recovered,
            candidate(&entry.first).to_json(), candidate(&entry.latest).to_json(),
        )
    }).collect::<Vec<_>>().join(",");
    let next_cursor = page.next_cursor.as_ref().map_or_else(
        || "null".to_owned(),
        |id| format!("\"{}\"", escape_json(id.as_str())),
    );
    let refusal = page.refusal.as_ref().map_or_else(
        || "null".to_owned(),
        |id| format!("\"{}\"", escape_json(id.as_str())),
    );
    format!(
        concat!(
            "{{\"schema\":\"fss.daemon_notification_outbox_page.v1\",\"mode\":\"live\",",
            "\"deployment_id\":\"{}\",\"contract_basis_digest\":\"{}\",",
            "\"head_sequence\":{},\"head_root\":\"{}\",\"total_entries\":{},",
            "\"page_entries\":{},\"omitted_entries\":{},\"review_required_entries\":{},",
            "\"scanned_through_sequence\":{},\"scan_in_progress\":{},\"refusal\":{},",
            "\"next_cursor\":{},\"automatic_dispatch\":false,\"dispatch_authority\":false,",
            "\"exact_current_event_revalidation_required\":true,\"entries\":[{}]}}"
        ),
        escape_json(&page.deployment_id),
        page.contract_basis_digest.to_text(),
        page.head.sequence,
        page.head.root.to_text(),
        page.total_entries,
        page.entries.len(),
        (page.total_entries as usize).saturating_sub(page.entries.len()),
        page.review_required_entries,
        page.scanned_through_sequence,
        page.scan_in_progress,
        refusal,
        next_cursor,
        entries,
    )
}

/// Renders retained observations and the exact flags needed to continue the same inventory.
#[must_use]
pub fn render_notification_outbox_page_text(page: &NotificationOutboxPage) -> String {
    let mut text = format!(
        "fss-daemon live notification outbox site={} head={} entries={} page_entries={} review_required={} scanned_through={} scan_in_progress={}\n",
        page.deployment_id,
        page.head.sequence,
        page.total_entries,
        page.entries.len(),
        page.review_required_entries,
        page.scanned_through_sequence,
        page.scan_in_progress,
    );
    for entry in &page.entries {
        let latest = candidate(&entry.latest);
        let _ = writeln!(
            text,
            "candidate={} event={} revision={} first_revision={} review_status={} event_digest={}",
            entry.candidate_id.to_text(),
            latest.event_id,
            latest.event_revision,
            entry.first.event_revision,
            latest.review_status(),
            latest.event_digest.to_text(),
        );
    }
    if let Some(refusal) = &page.refusal {
        let _ = writeln!(text, "canonical_recovery_refusal={refusal}");
    }
    if let Some(cursor) = &page.next_cursor {
        let _ = writeln!(
            text,
            "Next page: --after-event-id {} --head-sequence {} --head-root {}",
            cursor.as_str(),
            page.head.sequence,
            page.head.root.to_text(),
        );
    }
    text.push_str("Retained review references. Revalidate the current event and policy and approve an exact route before delivery.\n");
    text
}

fn candidate(observation: &NotificationReviewObservation) -> NotificationCandidate {
    NotificationCandidate {
        event_id: observation.event_id.clone(),
        event_revision: observation.event_revision,
        event_digest: observation.event_digest,
        decision_fingerprint: observation.decision_fingerprint,
        state: observation.state,
        prepare_alert: observation.prepare_alert,
        commit_sequence: observation.commit_sequence,
        history_root: observation.history_root,
        state_root: observation.state_root,
    }
}

#[cfg(test)]
mod tests {
    use fss_core::{ContentDigest, ErrorId, EventId, EventState, json_input};
    use fss_ipc::{NotificationOutboxPage, NotificationReviewEntry, NotificationReviewObservation};
    use fss_runtime::effect_journal::EffectJournalPin;

    use super::{render_notification_outbox_page_json, render_notification_outbox_page_text};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn live_review_json_preserves_cursor_original_receipts_and_authority_boundary() -> TestResult {
        let digest = ContentDigest::sha256(b"review");
        let first = NotificationReviewObservation {
            event_id: EventId::parse("event:a")?,
            event_revision: 3,
            event_digest: digest,
            decision_fingerprint: digest,
            state: EventState::Corroborated,
            prepare_alert: true,
            commit_sequence: 73,
            history_root: digest,
            state_root: digest,
        };
        let page = NotificationOutboxPage {
            deployment_id: "site:quoted\"scope".to_owned(),
            contract_basis_digest: digest,
            head: EffectJournalPin {
                sequence: 3,
                root: digest,
            },
            total_entries: 2,
            review_required_entries: 2,
            entries: vec![NotificationReviewEntry {
                candidate_id: digest,
                first: first.clone(),
                latest: first,
                observed_revisions: 1,
                recovered: true,
            }],
            next_cursor: Some(EventId::parse("event:a")?),
            scanned_through_sequence: 70,
            scan_in_progress: true,
            refusal: Some(ErrorId::parse("ERR-BUDGET-EXHAUSTED-001")?),
        };
        page.validate()?;
        let value = json_input::parse(&render_notification_outbox_page_json(&page))?;
        let object = value.object().ok_or("page object")?;
        assert_eq!(
            object["schema"].text(),
            Some("fss.daemon_notification_outbox_page.v1")
        );
        assert_eq!(
            object["deployment_id"].text(),
            Some(page.deployment_id.as_str())
        );
        assert_eq!(object["next_cursor"].text(), Some("event:a"));
        assert_eq!(object["head_sequence"].integer(), Some(3));
        assert_eq!(object["omitted_entries"].integer(), Some(1));
        assert_eq!(object["refusal"].text(), Some("ERR-BUDGET-EXHAUSTED-001"));
        assert_eq!(object["dispatch_authority"], json_input::Value::Bool(false));
        assert_eq!(
            object["exact_current_event_revalidation_required"],
            json_input::Value::Bool(true)
        );
        let rows = object["entries"].array().ok_or("entries")?;
        let row = rows[0].object().ok_or("entry")?;
        let first = row["first"].object().ok_or("first")?;
        assert_eq!(first["event_revision"].integer(), Some(3));
        assert_eq!(first["commit_sequence"].integer(), Some(73));
        let text = render_notification_outbox_page_text(&page);
        assert!(text.contains("--after-event-id event:a --head-sequence 3 --head-root sha256:"));
        assert!(text.contains("canonical_recovery_refusal=ERR-BUDGET-EXHAUSTED-001"));
        Ok(())
    }
}
