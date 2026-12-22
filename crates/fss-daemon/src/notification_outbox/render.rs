#![forbid(unsafe_code)]
//! Operator rendering for immutable notification review pages.

use std::fmt::Write;

use fss_ipc::{
    NotificationAdmission, NotificationAdmissionPage, NotificationAdmissionRow,
    NotificationOutboxPage, NotificationReviewObservation,
};

use super::admission::{REASONS, needs_attention};
use super::live_filter::{FilterSummary, FilteredAdmissions};
use super::{
    NotificationCandidate, NotificationHistoryPage, NotificationSiteHistoryPage, StandingReview,
    standing_json,
};
use crate::telemetry::escape_json;

impl NotificationHistoryPage {
    fn status(&self) -> &'static str {
        if self.candidate_id.is_some() {
            "retained"
        } else {
            "unknown"
        }
    }

    /// Historical references only. Gaps are explicit even across page boundaries.
    #[must_use]
    pub fn to_json(&self) -> String {
        let candidate = self
            .candidate_id
            .map_or_else(|| "null".to_owned(), |id| format!(r#""{}""#, id.to_text()));
        let next = self
            .next_cursor
            .map_or_else(|| "null".to_owned(), |n| n.to_string());
        let rows = self.observations.iter().map(|row| {
            format!(
                r#"{{"record":{},"unobserved_revisions_before":{},"event":{},"standing_admission":{}}}"#,
                row.record,
                row.unobserved_revisions_before,
                row.event.to_json(),
                standing_json(row.standing_admission.as_ref()),
            )
        }).collect::<Vec<_>>().join(",");
        format!(
            concat!(
                r#"{{"schema":"fss.daemon_notification_history.v1","deployment_id":"{}","#,
                r#""contract_basis_digest":"{}","head_sequence":{},"head_root":"{}","#,
                r#""event_id":"{}","status":"{}","candidate_id":{},"total_observations":{},"#,
                r#""skipped":{},"next_cursor":{},"automatic_dispatch":false,"dispatch_authority":false,"#,
                r#""exact_current_event_revalidation_required":true,"observations":[{}]}}"#
            ),
            escape_json(&self.deployment_id),
            self.contract_basis_digest.to_text(),
            self.head.sequence,
            self.head.root.to_text(),
            escape_json(self.event_id.as_str()),
            self.status(),
            candidate,
            self.total_observations,
            self.skipped,
            next,
            rows,
        )
    }

    /// Include both pin fields so an operator can continue without changing formats.
    #[must_use]
    pub fn to_text(&self) -> String {
        let mut output = format!(
            "site={} event={} status={} head_sequence={} head_root={} total={} skipped={}\n",
            self.deployment_id,
            self.event_id,
            self.status(),
            self.head.sequence,
            self.head.root.to_text(),
            self.total_observations,
            self.skipped,
        );
        for row in &self.observations {
            let _ = writeln!(
                output,
                "record={} revision={} unobserved_revisions_before={} review_status={} event_digest={} standing_admission={}",
                row.record,
                row.event.event_revision,
                row.unobserved_revisions_before,
                row.event.review_status(),
                row.event.event_digest.to_text(),
                row.standing_admission
                    .as_ref()
                    .map_or("unknown", StandingReview::status),
            );
        }
        if let Some(next) = self.next_cursor {
            let _ = writeln!(
                output,
                "Continue with --after-record {next} --head-sequence {} --head-root {}",
                self.head.sequence,
                self.head.root.to_text()
            );
        }
        output.push_str(
            "Historical review only. Severity and delivery unknown. No dispatch authority.\n",
        );
        output
    }
}

impl NotificationSiteHistoryPage {
    /// The site-wide view exposes the same admission counts as live review.
    #[must_use]
    pub fn to_json(&self) -> String {
        let next = self
            .next_cursor
            .map_or_else(|| "null".to_owned(), |n| n.to_string());
        let mut output = format!(
            concat!(
                r#"{{"schema":"fss.daemon_notification_site_history.v1","deployment_id":"{}","#,
                r#""contract_basis_digest":"{}","head_sequence":{},"head_root":"{}","#,
                r#""mode":"{}","total_entries":{},"total_observations":{},"matched_observations":{},"#,
                r#""skipped":{},"next_cursor":{},"automatic_dispatch":false,"dispatch_authority":false,"#,
                r#""exact_current_event_revalidation_required":true,"observations":["#
            ),
            escape_json(&self.deployment_id),
            self.contract_basis_digest.to_text(),
            self.head.sequence,
            self.head.root.to_text(),
            self.mode.as_str(),
            self.total_entries,
            self.total_observations,
            self.matched_observations,
            self.skipped,
            next,
        );
        for (index, row) in self.observations.iter().enumerate() {
            if index != 0 {
                output.push(',');
            }
            let _ = write!(
                output,
                concat!(
                    r#"{{"record":{},"candidate_id":"{}","unobserved_revisions_before":{},"#,
                    r#""event":{},"standing_admission":{}}}"#
                ),
                row.record,
                row.candidate_id.to_text(),
                row.unobserved_revisions_before,
                row.event.to_json(),
                render_decision(row.standing_admission, true),
            );
        }
        output.push_str("]}");
        output
    }

    /// Include the event handle for deeper inspection and the complete continuation.
    #[must_use]
    pub fn to_text(&self) -> String {
        let mut output = format!(
            "site={} history={} head_sequence={} head_root={} incidents={} total={} matched={} skipped={}\n",
            self.deployment_id,
            self.mode.as_str(),
            self.head.sequence,
            self.head.root.to_text(),
            self.total_entries,
            self.total_observations,
            self.matched_observations,
            self.skipped,
        );
        for row in &self.observations {
            let _ = writeln!(
                output,
                "record={} candidate={} event={} revision={} unobserved_revisions_before={} review_status={} event_digest={}{}",
                row.record,
                row.candidate_id.to_text(),
                row.event.event_id,
                row.event.event_revision,
                row.unobserved_revisions_before,
                row.event.review_status(),
                row.event.event_digest.to_text(),
                render_decision(row.standing_admission, false),
            );
        }
        if let Some(next) = self.next_cursor {
            let _ = writeln!(
                output,
                "Next page: --history {} --after-record {next} --head-sequence {} --head-root {}",
                self.mode.as_str(),
                self.head.sequence,
                self.head.root.to_text()
            );
        }
        output.push_str(
            "Retained observations only. Severity and delivery unknown. No dispatch authority.\n",
        );
        output
    }
}

/// Renders a validated live review page without implying evidence or dispatch authority.
#[must_use]
pub fn render_notification_outbox_page_json(page: &NotificationOutboxPage) -> String {
    page_json(page, None, None)
}

/// Render a checked v2 page, keeping the historical reason counts separate
/// from current restrictions, severity and any provider outcome.
pub fn render_notification_admission_page(
    page: &NotificationAdmissionPage,
    json: bool,
) -> Result<String, fss_core::ContractError> {
    page.validate()?;
    Ok(if json {
        page_json(&page.inventory, Some(&page.admissions), None)
    } else {
        page_text(&page.inventory, Some(&page.admissions), None)
    })
}

impl FilteredAdmissions {
    /// Render only after the entire pinned inventory has passed validation.
    #[must_use]
    pub fn render(&self, json: bool) -> String {
        let render = if json { page_json } else { page_text };
        render(
            &self.page.inventory,
            Some(&self.page.admissions),
            Some(&self.summary),
        )
    }
}

fn page_json(
    page: &NotificationOutboxPage,
    admissions: Option<&[NotificationAdmissionRow]>,
    filter: Option<&FilterSummary>,
) -> String {
    let schema = if filter.is_some() {
        "fss.daemon_notification_admission_filter.v1"
    } else if admissions.is_some() {
        "fss.daemon_notification_outbox_page.v2"
    } else {
        "fss.daemon_notification_outbox_page.v1"
    };
    let selection = filter.map_or_else(String::new, |s| {
        format!(
            concat!(
                "\"filter\":\"{}\",\"scope\":\"latest_retained\",\"matched_entries\":{},",
                "\"skipped\":{},\"attention_required_entries\":{},\"unknown_entries\":{},",
                "\"incidents_with_revision_gaps\":{},\"source_pages\":{},"
            ),
            s.filter.label(),
            s.matched,
            s.skipped,
            s.attention,
            s.unknown,
            s.gaps,
            s.pages
        )
    });
    let entries = page.entries.iter().enumerate().map(|(i,entry)| {
        let detail = admissions.map_or_else(String::new, |rows| {
            format!(r#","standing_admission":{}"#, render_decision(rows[i].decision, true))
        });
        format!(
            "{{\"candidate_id\":\"{}\",\"observed_revisions\":{},\"recovered\":{},\"first\":{},\"latest\":{}{detail}}}",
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
            "{{\"schema\":\"{}\",\"mode\":\"live\",{}",
            "\"deployment_id\":\"{}\",\"contract_basis_digest\":\"{}\",",
            "\"head_sequence\":{},\"head_root\":\"{}\",\"total_entries\":{},",
            "\"page_entries\":{},\"omitted_entries\":{},\"review_required_entries\":{},",
            "\"scanned_through_sequence\":{},\"scan_in_progress\":{},\"refusal\":{},",
            "\"next_cursor\":{},\"automatic_dispatch\":false,\"dispatch_authority\":false,",
            "\"exact_current_event_revalidation_required\":true,\"entries\":[{}]}}"
        ),
        schema,
        selection,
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
    page_text(page, None, None)
}

fn page_text(
    page: &NotificationOutboxPage,
    admissions: Option<&[NotificationAdmissionRow]>,
    filter: Option<&FilterSummary>,
) -> String {
    let mut text = format!(
        "fss-daemon live notification outbox site={} head={} head_root={} entries={} page_entries={} review_required={} scanned_through={} scan_in_progress={}\n",
        page.deployment_id,
        page.head.sequence,
        page.head.root.to_text(),
        page.total_entries,
        page.entries.len(),
        page.review_required_entries,
        page.scanned_through_sequence,
        page.scan_in_progress,
    );
    if let Some(s) = filter {
        let _ = writeln!(
            text,
            "filter={} scope=latest_retained matched_entries={} skipped={} attention_required_entries={} unknown_entries={} incidents_with_revision_gaps={} source_pages={}",
            s.filter.label(),
            s.matched,
            s.skipped,
            s.attention,
            s.unknown,
            s.gaps,
            s.pages
        );
        text.push_str("Earlier decisions may have been replaced. An empty selection cannot establish absence or delivery.\n");
    }
    for (i, entry) in page.entries.iter().enumerate() {
        let latest = candidate(&entry.latest);
        let detail =
            admissions.map_or_else(String::new, |rows| render_decision(rows[i].decision, false));
        let _ = writeln!(
            text,
            "candidate={} event={} revision={} first_revision={} observed_revisions={} unobserved_revisions={} review_status={} event_digest={detail_digest}{detail}",
            entry.candidate_id.to_text(),
            latest.event_id,
            latest.event_revision,
            entry.first.event_revision,
            entry.observed_revisions,
            latest
                .event_revision
                .saturating_sub(u64::from(entry.observed_revisions)),
            latest.review_status(),
            detail_digest = latest.event_digest.to_text(),
        );
    }
    if let Some(refusal) = &page.refusal {
        let _ = writeln!(text, "canonical_recovery_refusal={refusal}");
    }
    if let Some(cursor) = &page.next_cursor {
        let _ = writeln!(
            text,
            "Next page: {}--after-event-id{}{} --head-sequence {} --head-root {}",
            if let Some(s) = filter {
                format!("--live --admissions --filter {} ", s.filter.label())
            } else if admissions.is_some() {
                "--admissions ".to_owned()
            } else {
                String::new()
            },
            if cursor.as_str().starts_with('-') {
                "="
            } else {
                " "
            },
            cursor.as_str(),
            page.head.sequence,
            page.head.root.to_text(),
        );
    }
    text.push_str("Retained review references. Revalidate the current event and policy and approve an exact route before delivery.\n");
    text
}

fn render_decision(decision: NotificationAdmission, json: bool) -> String {
    let mut extra = String::new();
    let status = match decision {
        NotificationAdmission::Unknown => "unknown",
        NotificationAdmission::MissingEvent => "event_unavailable",
        NotificationAdmission::SnapshotUnavailable => "snapshot_unavailable",
        NotificationAdmission::Superseded(revision) => {
            extra = if json {
                format!(r#","newer_revision":{revision}"#)
            } else {
                format!(" newer_revision={revision}")
            };
            "superseded"
        }
        NotificationAdmission::Evaluated(counts) => {
            let mut values = Vec::new();
            for (tag, count) in counts.iter().enumerate() {
                if *count == 0 {
                    continue;
                }
                let label = if tag == 0 {
                    "queued"
                } else {
                    REASONS[tag - 1].1
                };
                values.push(if json {
                    format!(r#""{label}":{count}"#)
                } else {
                    format!("{label}={count}")
                });
            }
            extra = if json {
                format!(r#","counts":{{{}}}"#, values.join(","))
            } else {
                format!(" {}", values.join(" "))
            };
            if needs_attention(decision) {
                "attention_required"
            } else if counts[0] > 0 {
                "queued"
            } else {
                "held"
            }
        }
    };
    if json {
        format!(r#"{{"status":"{status}","severity":"unknown","delivery":"unknown"{extra}}}"#)
    } else {
        format!(" standing_admission={status}{extra} severity=unknown delivery=unknown")
    }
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
    fn historical_counts_keep_unknown_distinct_from_a_held_rule() -> TestResult {
        use fss_ipc::NotificationAdmission::*;
        for (decision, status) in [
            (Unknown, "unknown"),
            (SnapshotUnavailable, "snapshot_unavailable"),
            (MissingEvent, "event_unavailable"),
            (Superseded(77), "superseded"),
        ] {
            let value = json_input::parse(&super::render_decision(decision, true))?;
            let fields = value.object().ok_or("decision")?;
            assert_eq!(fields["status"].text(), Some(status));
            assert!(!fields.contains_key("counts"));
            if let Superseded(revision) = decision {
                assert_eq!(
                    fields["newer_revision"].integer(),
                    Some(i128::from(revision))
                );
            }
        }
        for (i, (_, name, urgent)) in super::REASONS.iter().enumerate() {
            let mut counts = [0; 16];
            counts[i + 1] = 1;
            for queued in [0, 31] {
                counts[0] = queued;
                let text = super::render_decision(Evaluated(counts), false);
                let json = super::render_decision(Evaluated(counts), true);
                let value = json_input::parse(&json)?;
                let fields = value.object().ok_or("decision")?;
                let expected = if *urgent {
                    "attention_required"
                } else if queued > 0 {
                    "queued"
                } else {
                    "held"
                };
                assert_eq!(fields["status"].text(), Some(expected));
                assert_eq!(
                    fields["counts"].object().ok_or("counts")?[*name].integer(),
                    Some(1)
                );
                assert!(text.contains(&format!("{name}=1")));
                assert!(text.contains(&format!("standing_admission={expected}")));
            }
        }
        Ok(())
    }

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
        assert!(text.contains(&format!("head=3 head_root={}", page.head.root.to_text())));
        assert!(text.contains("first_revision=3 observed_revisions=1 unobserved_revisions=2"));
        assert!(text.contains("--after-event-id event:a --head-sequence 3 --head-root sha256:"));
        assert!(text.contains("canonical_recovery_refusal=ERR-BUDGET-EXHAUSTED-001"));
        let mut unusual = page;
        for label in ["--live", "-h"] {
            let id = EventId::parse(label)?;
            unusual.entries[0].first.event_id = id.clone();
            unusual.entries[0].latest.event_id = id.clone();
            unusual.next_cursor = Some(id);
            unusual.validate()?;
            assert!(
                render_notification_outbox_page_text(&unusual)
                    .contains(&format!("--after-event-id={label} "))
            );
        }
        Ok(())
    }
}
