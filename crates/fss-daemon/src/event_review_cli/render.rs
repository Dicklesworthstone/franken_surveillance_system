#![forbid(unsafe_code)]
//! Operator-facing previews keep assertion provenance separate from model and effect truth.

use fss_daemon::{escape_json, storage::StorageCommitReceipt};
use fss_reference::event_review::{ReviewDisposition, ReviewRecord};

use super::Outcome;

fn quoted(value: &str) -> String {
    format!("\"{}\"", escape_json(value))
}
fn optional(value: Option<&str>) -> String {
    value.map_or_else(|| "null".to_owned(), quoted)
}

fn statement(record: Option<&ReviewRecord>) -> String {
    record.map_or_else(|| "null".to_owned(), |record| format!(
        "{{\"source\":\"operator_asserted\",\"principal\":{},\"site\":{},\"disposition\":{},\"reason\":{},\"expected_revision\":{},\"statement_digest\":{}}}",
        quoted(record.principal()), quoted(record.site()), quoted(record.request().disposition.as_str()),
        quoted(&record.request().reason), quoted(&record.request().expected_revision.to_text()), quoted(&record.digest().to_text()),
    ))
}

fn receipt(value: Option<&StorageCommitReceipt>) -> String {
    value.map_or_else(|| "null".to_owned(), |value| format!(
        "{{\"commit_sequence\":{},\"state_root\":{},\"history_root\":{},\"batch_digest\":{},\"checkpoint_failure\":{},\"projection_snapshot_failure\":{}}}",
        value.commit_sequence, quoted(&value.authority_root.to_text()), quoted(&value.history_root.to_text()),
        quoted(&value.batch_digest.to_text()), optional(value.checkpoint_failure.as_deref()),
        optional(value.projection_snapshot_failure.as_deref()),
    ))
}

pub(super) fn json(outcome: &Outcome, cleanup: Option<&str>) -> String {
    let fields = match outcome {
        Outcome::Show(view) => {
            let allowed = [
                ReviewDisposition::Investigate,
                ReviewDisposition::Resolve,
                ReviewDisposition::Reject,
            ]
            .into_iter()
            .filter(|disposition| disposition.allowed_from(view.event.state))
            .map(|disposition| quoted(disposition.as_str()))
            .collect::<Vec<_>>()
            .join(",");
            format!(
                "\"action\":\"show\",\"event_id\":{},\"event_revision\":{},\"event_digest\":{},\"event_state\":{},\"head_sequence\":{},\"allowed_dispositions\":[{}],\"review\":{},\"receipt\":{},\"published\":false",
                quoted(view.event.event_id.as_str()),
                view.event.revision,
                quoted(&view.event.revision_digest().to_text()),
                quoted(view.event.state.as_str()),
                view.head.commit_sequence,
                allowed,
                statement(view.review.as_ref()),
                receipt(Some(&view.receipt))
            )
        }
        Outcome::Preview(preview)
        | Outcome::Commit(super::NativeEventReviewReport { preview, .. }) => {
            let (action, published, publication, refresh) = match outcome {
                Outcome::Commit(report) => (
                    "commit",
                    report.published,
                    Some(&report.receipt),
                    report.retention_refresh_failure.as_deref(),
                ),
                _ => ("preview", false, None, None),
            };
            let event = preview.review().event();
            format!(
                "\"action\":{},\"event_id\":{},\"event_revision\":{},\"event_digest\":{},\"event_state\":{},\"head_sequence\":{},\"approval_digest\":{},\"review\":{},\"already_published\":{},\"published\":{},\"receipt\":{},\"retention_refresh_failure\":{}",
                quoted(action),
                quoted(event.event_id.as_str()),
                event.revision,
                quoted(&event.revision_digest().to_text()),
                quoted(event.state.as_str()),
                preview.head().commit_sequence,
                quoted(&preview.approval().to_text()),
                statement(Some(preview.review().record())),
                preview.already_published(),
                published,
                receipt(publication),
                optional(refresh)
            )
        }
        Outcome::CommittedProjectionFailure(committed) => format!(
            "\"action\":\"commit\",\"event_id\":{},\"approval_digest\":{},\"published\":true,\"projection_ready\":false,\"receipt\":{{\"commit_sequence\":{},\"state_root\":{},\"history_root\":{},\"batch_digest\":{}}},\"checkpoint_failure\":{},\"projection_failure\":{}",
            quoted(committed.event.as_str()),
            quoted(&committed.approval.to_text()),
            committed.receipt.sequence,
            quoted(&committed.receipt.anchor.state_root.to_text()),
            quoted(&committed.receipt.history_root.to_text()),
            quoted(&committed.receipt.batch_digest.to_text()),
            optional(committed.checkpoint_failure.as_deref()),
            quoted(&committed.projection_failure),
        ),
    };
    format!(
        "{{\"schema\":\"fss.daemon_native_event_review.v1\",{fields},\"external_effects_dispatched\":0,\"holds_released\":0,\"historical_evidence_unchanged\":true,\"cleanup_refusal\":{},\"recovery_required\":{}}}",
        optional(cleanup),
        outcome.requires_recovery() || cleanup.is_some()
    )
}

pub(super) fn text(outcome: &Outcome, cleanup: Option<&str>) -> String {
    let mut result = match outcome {
        Outcome::Show(view) => {
            let allowed = [
                ReviewDisposition::Investigate,
                ReviewDisposition::Resolve,
                ReviewDisposition::Reject,
            ]
            .into_iter()
            .filter(|disposition| disposition.allowed_from(view.event.state))
            .map(ReviewDisposition::as_str)
            .collect::<Vec<_>>()
            .join(", ");
            let provenance = view.review.as_ref().map_or_else(String::new, |record| {
                format!(
                    "Operator assertion by {}: {}\nReason: {}\n",
                    record.principal(),
                    record.request().disposition.as_str(),
                    record.request().reason
                )
            });
            format!(
                "Event {} revision {} ({})\nRevision digest: {}\nAllowed dispositions: {}\n{provenance}",
                view.event.event_id,
                view.event.revision,
                view.event.state.as_str(),
                view.event.revision_digest().to_text(),
                if allowed.is_empty() { "none" } else { &allowed }
            )
        }
        Outcome::Preview(preview)
        | Outcome::Commit(super::NativeEventReviewReport { preview, .. }) => {
            let event = preview.review().event();
            let record = preview.review().record();
            let status = match outcome {
                Outcome::Commit(report) if report.published => format!(
                    "Published in canonical commit {}",
                    report.receipt.commit_sequence
                ),
                Outcome::Commit(report) => format!(
                    "Verified existing canonical commit {}; no new append",
                    report.receipt.commit_sequence
                ),
                _ if preview.already_published() => {
                    "Preview verified an already-published identical review".to_owned()
                }
                _ => "Preview only; no publication".to_owned(),
            };
            format!(
                "{status}\nEvent {} -> revision {} ({})\nReviewed revision: {}\nOperator assertion by {}: {}\nReason: {}\nApproval digest: {}\n",
                event.event_id,
                event.revision,
                event.state.as_str(),
                record.request().expected_revision.to_text(),
                record.principal(),
                record.request().disposition.as_str(),
                record.request().reason,
                preview.approval().to_text()
            )
        }
        Outcome::CommittedProjectionFailure(committed) => format!(
            "Review for {} was durably published in canonical commit {}, but its projection requires recovery.\nApproval digest: {}\nReopen storage and inspect before retrying.\n",
            committed.event,
            committed.receipt.sequence,
            committed.approval.to_text()
        ),
    };
    result.push_str("Historical evidence and model receipts preserved; operator assertion is not verified ground truth.\nNo alert sent; no evidence holds released. Terminal incident holds can be released separately with event-holds.\n");
    if let Outcome::Commit(report) = outcome {
        if let Some(failure) = &report.retention_refresh_failure {
            result.push_str(&format!("Recovery required: {failure}\n"));
        }
    }
    if let Some(cleanup) = cleanup {
        result.push_str(&format!("Cleanup refusal: {cleanup}\n"));
    }
    result
}
