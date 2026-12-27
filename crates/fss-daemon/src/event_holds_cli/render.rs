#![forbid(unsafe_code)]
//! Bounded operator output preserves the exact release approval and committed result.

use std::fmt::Write;

use fss_daemon::escape_json;

use super::{CommittedRelease, Outcome};

fn quoted(value: &str) -> String {
    format!("\"{}\"", escape_json(value))
}

fn optional(value: Option<&str>) -> String {
    value.map_or_else(|| "null".to_owned(), quoted)
}

pub(super) fn json(outcome: &Outcome, cleanup_refusal: Option<&str>) -> String {
    let (plan, action, released, receipt, refresh_failure) = match outcome {
        Outcome::Preview(plan) => (plan, "preview", 0, None, None),
        Outcome::Release(report) => (
            &report.preview,
            "release",
            report.released_holds,
            report.receipt.as_ref(),
            report.retention_refresh_failure.as_deref(),
        ),
        Outcome::CommittedProjectionFailure(committed) => {
            return committed_json(committed, cleanup_refusal);
        }
    };
    let holds = plan.holds.iter().map(|hold| {
        format!(
            concat!(
                "{{\"hold_id\":{},\"target_digest\":{},\"generation\":{},\"committed_sequence\":{},",
                "\"validity\":{{\"earliest_ns\":{},\"latest_ns\":{}}}}}"
            ),
            quoted(&hold.hold_id), quoted(&hold.target_digest.to_text()),
            hold.generation, hold.committed_sequence,
            quoted(&hold.validity.earliest.0.to_string()), quoted(&hold.validity.latest.0.to_string()),
        )
    }).collect::<Vec<_>>().join(",");
    let receipt = receipt.map_or_else(|| "null".to_owned(), |receipt| {
        format!(
            concat!(
                "{{\"commit_sequence\":{},\"history_root\":{},\"state_root\":{},",
                "\"batch_digest\":{},\"checkpoint_failure\":{},\"projection_snapshot_failure\":{}}}"
            ),
            receipt.commit_sequence, quoted(&receipt.history_root.to_text()),
            quoted(&receipt.authority_root.to_text()), quoted(&receipt.batch_digest.to_text()),
            optional(receipt.checkpoint_failure.as_deref()),
            optional(receipt.projection_snapshot_failure.as_deref()),
        )
    });
    format!(
        concat!(
            "{{\"schema\":\"fss.daemon_event_hold_release.v1\",\"action\":{},",
            "\"deployment_id\":{},\"deployment_root_digest\":{},\"contract_basis_digest\":{},",
            "\"principal_id\":{},\"event_id\":{},\"event_revision\":{},\"event_digest\":{},",
            "\"event_state\":{},\"head_sequence\":{},\"history_root\":{},\"state_root\":{},",
            "\"approval_digest\":{},\"hold_count\":{},\"holds\":[{}],",
            "\"released_holds\":{},\"release_receipt\":{},\"retention_refresh_failure\":{},",
            "\"cleanup_refusal\":{},\"recovery_required\":{},",
            "\"bytes_deleted\":0,\"other_holds_unchanged\":true,",
            "\"retention_maintenance_required_for_reclamation\":true}}"
        ),
        quoted(action),
        quoted(&plan.deployment_id),
        quoted(&plan.deployment_root_digest.to_text()),
        quoted(&plan.contract_basis_digest.to_text()),
        quoted(&plan.principal_id),
        quoted(plan.event_id.as_str()),
        plan.event_revision,
        quoted(&plan.event_digest.to_text()),
        quoted(plan.state.as_str()),
        plan.head.commit_sequence,
        quoted(&plan.head.history_root.to_text()),
        quoted(&plan.head.authority_root.to_text()),
        quoted(&plan.approval_digest.to_text()),
        plan.holds.len(),
        holds,
        released,
        receipt,
        optional(refresh_failure),
        optional(cleanup_refusal),
        outcome.requires_recovery() || cleanup_refusal.is_some(),
    )
}

pub(super) fn text(outcome: &Outcome, cleanup_refusal: Option<&str>) -> String {
    let (plan, report) = match outcome {
        Outcome::Preview(plan) => (plan, None),
        Outcome::Release(report) => (&report.preview, Some(report)),
        Outcome::CommittedProjectionFailure(committed) => {
            return committed_text(committed, cleanup_refusal);
        }
    };
    let mut result = format!(
        "fss-daemon event holds site={} event={} revision={} state={} head={}\n",
        plan.deployment_id,
        plan.event_id,
        plan.event_revision,
        plan.state.as_str(),
        plan.head.commit_sequence,
    );
    if let Some(report) = report {
        let _ = writeln!(result, "Released {} event holds.", report.released_holds);
        if let Some(receipt) = &report.receipt {
            let _ = writeln!(
                result,
                "Committed sequence={} history_root={}",
                receipt.commit_sequence,
                receipt.history_root.to_text()
            );
        }
        if let Some(error) = &report.retention_refresh_failure {
            let _ = writeln!(result, "Retention refresh requires attention: {error}");
        }
    } else {
        let _ = writeln!(
            result,
            "{} active event holds selected for release.",
            plan.holds.len()
        );
        let _ = writeln!(
            result,
            "Approval: --approve {}",
            plan.approval_digest.to_text()
        );
    }
    for hold in &plan.holds {
        let _ = writeln!(
            result,
            "hold={} target={} generation={}",
            hold.hold_id,
            hold.target_digest.to_text(),
            hold.generation
        );
    }
    if let Some(error) = cleanup_refusal {
        let _ = writeln!(result, "Storage cleanup requires attention: {error}");
    }
    result.push_str("Other holds are unchanged. Existing retention maintenance determines when eligible footage can be reclaimed; this command deletes no footage.\n");
    result
}

fn committed_json(committed: &CommittedRelease, cleanup_refusal: Option<&str>) -> String {
    let receipt = &committed.receipt;
    format!(
        concat!(
            "{{\"schema\":\"fss.daemon_event_hold_release.v1\",\"action\":\"release\",",
            "\"status\":\"committed_projection_recovery_required\",",
            "\"event_id\":{},\"approval_digest\":{},\"canonical_committed\":true,",
            "\"release_receipt\":{{\"commit_sequence\":{},\"batch_id\":{},",
            "\"batch_digest\":{},\"history_root\":{},\"state_root\":{},",
            "\"site_lineage\":{},\"ledger_epoch\":{}}},",
            "\"released_holds\":null,\"checkpoint_failure\":{},\"projection_failure\":{},",
            "\"cleanup_refusal\":{},\"recovery_required\":true,",
            "\"bytes_deleted\":0,\"other_holds_unchanged\":true,",
            "\"retention_maintenance_required_for_reclamation\":true}}"
        ),
        quoted(committed.event_id.as_str()),
        quoted(&committed.approval_digest.to_text()),
        receipt.sequence,
        quoted(receipt.batch_id.as_str()),
        quoted(&receipt.batch_digest.to_text()),
        quoted(&receipt.history_root.to_text()),
        quoted(&receipt.anchor.state_root.to_text()),
        quoted(&receipt.anchor.site_lineage),
        receipt.anchor.ledger_epoch,
        optional(committed.checkpoint_failure.as_deref()),
        quoted(&committed.projection_failure),
        optional(cleanup_refusal),
    )
}

fn committed_text(committed: &CommittedRelease, cleanup_refusal: Option<&str>) -> String {
    let receipt = &committed.receipt;
    let mut result = format!(
        concat!(
            "Event hold release committed for event={} at sequence={}.\n",
            "Batch={} digest={} history_root={} state_root={}\n",
            "Projection recovery is required: {}\n",
            "Reopen storage and inspect a fresh preview before any further release.\n"
        ),
        committed.event_id,
        receipt.sequence,
        receipt.batch_id,
        receipt.batch_digest.to_text(),
        receipt.history_root.to_text(),
        receipt.anchor.state_root.to_text(),
        committed.projection_failure,
    );
    if let Some(error) = &committed.checkpoint_failure {
        let _ = writeln!(result, "Ledger checkpoint requires attention: {error}");
    }
    if let Some(error) = cleanup_refusal {
        let _ = writeln!(result, "Storage cleanup requires attention: {error}");
    }
    result.push_str(
        "The canonical receipt remains authoritative. This command deletes no footage.\n",
    );
    result
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use fss_core::{
        BatchId, CaptureInterval, ContentDigest, EventId, EventState, LedgerAnchor, TimestampNs,
        json_input,
    };
    use fss_daemon::DaemonError;
    use fss_daemon::storage::{
        EventHoldReleaseEntry, EventHoldReleasePreview, EventHoldReleaseReport,
    };
    use fss_ledger::CommitReceipt;
    use fss_projection_store::{CombinerError, ProjectionAnchor, ProjectionError};

    use super::*;

    #[test]
    fn rendered_release_retains_approval_scope_and_cleanup_uncertainty()
    -> Result<(), Box<dyn std::error::Error>> {
        let digest = ContentDigest::sha256(b"event hold fixture");
        let plan = EventHoldReleasePreview {
            deployment_id: "site:quoted\"scope".to_owned(),
            deployment_root_digest: digest,
            contract_basis_digest: digest,
            principal_id: "principal:local-operator".to_owned(),
            event_id: EventId::parse("event:gate")?,
            event_revision: 4,
            event_digest: digest,
            state: EventState::Resolved,
            head: ProjectionAnchor {
                commit_sequence: 40,
                authority_root: digest,
                history_root: digest,
                high_water_digest: digest,
            },
            holds: vec![EventHoldReleaseEntry {
                hold_id: "hold:event-gop:fixture".to_owned(),
                target_digest: digest,
                generation: 1,
                committed_sequence: 2,
                validity: CaptureInterval::new(TimestampNs(1), TimestampNs(2))?,
            }],
            approval_digest: digest,
        };
        let rendered = json(&Outcome::Preview(plan.clone()), None);
        let value = json_input::parse(&rendered)?;
        let object = value.object().ok_or("missing preview object")?;
        assert_eq!(
            object["deployment_id"].text(),
            Some(plan.deployment_id.as_str())
        );
        assert_eq!(
            object["approval_digest"].text(),
            Some(digest.to_text().as_str())
        );
        assert_eq!(object["hold_count"].integer(), Some(1));
        assert_eq!(object["bytes_deleted"].integer(), Some(0));
        let outcome = Outcome::Release(EventHoldReleaseReport {
            preview: plan,
            released_holds: 0,
            receipt: None,
            retention_refresh_failure: Some("ERR-STORAGE-READ-001".to_owned()),
        });
        let rendered = json(&outcome, Some("ERR-DAEMON-STORAGE-001"));
        let value = json_input::parse(&rendered)?;
        let object = value.object().ok_or("missing release object")?;
        assert_eq!(object["action"].text(), Some("release"));
        assert_eq!(object["released_holds"].integer(), Some(0));
        assert_eq!(
            object["retention_refresh_failure"].text(),
            Some("ERR-STORAGE-READ-001")
        );
        assert_eq!(
            object["cleanup_refusal"].text(),
            Some("ERR-DAEMON-STORAGE-001")
        );
        assert_eq!(object["recovery_required"].boolean(), Some(true));
        assert!(text(&outcome, None).contains("deletes no footage"));
        Ok(())
    }

    #[test]
    fn committed_projection_failure_keeps_the_durable_receipt_and_requires_recovery()
    -> Result<(), Box<dyn std::error::Error>> {
        let digest = ContentDigest::sha256(b"committed release");
        let mut anchor = LedgerAnchor::genesis("site:release-test");
        anchor.commit_sequence = 77;
        anchor.state_root = digest;
        let receipt = Arc::new(CommitReceipt {
            sequence: 77,
            batch_id: BatchId::parse("batch:release-test")?,
            batch_digest: digest,
            anchor,
            history_root: digest,
        });
        let event = EventId::parse("event:gate")?;
        let outcome = super::super::release_outcome(
            Err(DaemonError::Combiner(
                CombinerError::CommittedProjectionFailed {
                    receipt: Arc::clone(&receipt),
                    checkpoint_failure: Some(Arc::from("checkpoint refused")),
                    source: Arc::new(ProjectionError::InvalidRequest(
                        "projection fixture refusal",
                    )),
                },
            )),
            &event,
            digest,
        )?;
        assert!(outcome.requires_recovery());
        let rendered = json(&outcome, Some("ERR-DAEMON-STORAGE-001"));
        let value = json_input::parse(&rendered)?;
        let object = value.object().ok_or("missing committed failure object")?;
        assert_eq!(object["canonical_committed"].boolean(), Some(true));
        assert_eq!(object["recovery_required"].boolean(), Some(true));
        assert_eq!(object["released_holds"], json_input::Value::Null);
        assert_eq!(object["event_id"].text(), Some(event.as_str()));
        assert_eq!(
            object["checkpoint_failure"].text(),
            Some("checkpoint refused")
        );
        assert_eq!(
            object["cleanup_refusal"].text(),
            Some("ERR-DAEMON-STORAGE-001")
        );
        let retained = object["release_receipt"]
            .object()
            .ok_or("lost durable receipt")?;
        assert_eq!(
            retained["commit_sequence"].integer(),
            Some(i128::from(receipt.sequence))
        );
        assert_eq!(retained["batch_id"].text(), Some(receipt.batch_id.as_str()));
        assert_eq!(
            retained["batch_digest"].text(),
            Some(digest.to_text().as_str())
        );
        let message = text(&outcome, None);
        assert!(message.contains("release committed"));
        assert!(message.contains("Projection recovery is required"));
        assert!(!message.contains("Released 0"));
        Ok(())
    }
}
