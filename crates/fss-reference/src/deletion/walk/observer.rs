#![forbid(unsafe_code)]
//! A retained beat is a downstream reference, not a second owner of its input.
//! Coalescing must never convert an unrelated beat or reset into deletion authority.

use super::super::{JOURNAL_KIND, STAGE_DELETION_OBSERVER};
use super::{
    BTreeMap, BTreeSet, ContentDigest, DeletionError, EvidenceDeltaBatch, Finding, Universe,
};
use super::{DeletionPlan, ReferenceDeployment, ReplayCx, checkpoint};
use crate::agent_orient::read_observer_inventory;
use crate::observer_cognition::retained::{OBSERVER_EVENT_FAMILY, RetainedObserverEvent};
use fss_core::semantic_observer::ObserverTranscriptDisposition;
use fss_core::{EvidenceDelta, ObserverExecutionTier, ProviderRetentionClass};

pub(super) fn candidate(delta: &EvidenceDelta) -> bool {
    delta.family == OBSERVER_EVENT_FAMILY
        || delta.object_id.as_str().starts_with("obj:observer-event:")
        || delta.delta_id.starts_with("delta:observer-event:")
}

/// A sidecar can restrict deletion. It can never grant authority over spool objects.
#[derive(Debug)]
pub(super) struct Journal {
    outcomes: Vec<Outcome>,
    pending: Option<(Option<ContentDigest>, Finding)>,
}

#[derive(Debug)]
struct Outcome {
    source: Option<ContentDigest>,
    residual: Finding,
    sealed: Option<ContentDigest>,
}

impl Journal {
    pub(super) fn read(
        deployment: &dyn crate::RetainedSource,
        cx: &ReplayCx,
    ) -> Result<Self, DeletionError> {
        let check = || checkpoint(cx, STAGE_DELETION_OBSERVER);
        check()?;
        let inventory = read_observer_inventory(
            deployment.root(),
            &|| cx.is_cancelled(),
            |ledger, bytes| (ledger.records, ContentDigest::sha256(bytes), bytes.len()),
            |stage, bytes| (stage, ContentDigest::sha256(bytes), bytes.len()),
        );
        check()?;
        let (journal, staging) = inventory.map_err(|_| DeletionError::RecordMismatch)?;
        let mut outcomes = Vec::new();
        if let Some((records, file, bytes)) = journal {
            let batches = deployment.ledger().batches();
            for record in records {
                check()?;
                // Compare the exact anchor in the retained chain, including genesis.
                let sequence = record.anchor_commit_sequence;
                let anchor = if sequence == 0 {
                    batches
                        .first()
                        .map_or_else(|| deployment.current_anchor(), |b| &b.basis_anchor)
                } else {
                    let index = batches
                        .binary_search_by_key(&sequence, |batch| batch.new_anchor.commit_sequence)
                        .map_err(|_| DeletionError::RecordMismatch)?;
                    &batches[index].new_anchor
                };
                if anchor.commit_sequence != sequence
                    || anchor.state_root != record.anchor_state_root
                {
                    return Err(DeletionError::RecordMismatch);
                }
                let sealed = match &record.transcript_disposition {
                    ObserverTranscriptDisposition::SealedCapsule(digest) => Some(*digest),
                    ObserverTranscriptDisposition::ExplicitOmission(_) => None,
                };
                // Lifecycle markers convey no additional derived detail. An unlinked
                // adjudication, by contrast, cannot be ruled out of the copy graph.
                if sealed.is_none() && !record.kind.carries_redactable_detail() {
                    continue;
                }
                let source = record.source_frame_digest;
                let binding = source.map_or_else(|| "unresolved".to_owned(), |d| d.to_text());
                let disposition = if sealed.is_some() {
                    "sealed"
                } else {
                    "explicit_omission"
                };
                // The journal does not witness execution tier, endpoint or provider
                // retention. Keep egress unknown even for an omitted transcript.
                let residual = Finding {
                    kind: JOURNAL_KIND.to_owned(),
                    subject: record.record_digest().to_text(),
                    detail: format!(
                        "source={binding} journal={file} bytes={bytes} sequence={} transcript={disposition} local_metadata=retained egress=unknown remote_erasure=not_proven",
                        record.record_seq,
                    ),
                };
                outcomes.push(Outcome {
                    source,
                    residual,
                    sealed,
                });
            }
        }
        let mut pending = None;
        if let Some((stage, file, bytes)) = staging {
            if stage.pre_commit_sequence > deployment.current_anchor().commit_sequence {
                return Err(DeletionError::RecordMismatch);
            }
            if stage.source_frame_digest.is_some() || stage.kind.carries_redactable_detail() {
                pending = Some((
                    stage.source_frame_digest,
                    Finding {
                        kind: "pending_observer_outcome".to_owned(),
                        subject: file.to_text(),
                        detail: format!(
                            "bytes={bytes} publication is unresolved, reconcile the staged observer outcome before deletion"
                        ),
                    },
                ));
            }
        }
        check()?;
        Ok(Self { outcomes, pending })
    }

    pub(super) fn project(
        &self,
        in_scope: impl Fn(ContentDigest) -> bool,
        blockers: &mut Vec<Finding>,
        unknown: &mut Vec<Finding>,
    ) {
        for outcome in &self.outcomes {
            if outcome.source.is_some_and(|source| !in_scope(source))
                && !outcome.sealed.is_some_and(&in_scope)
            {
                continue;
            }
            unknown.push(outcome.residual.clone());
            if let Some(digest) = outcome.sealed {
                blockers.push(Finding {
                    kind: "sealed_observer_transcript".to_owned(),
                    subject: digest.to_text(),
                    detail: format!(
                        "observer_outcome={} separate custody and erasure are unverified",
                        outcome.residual.subject
                    ),
                });
            }
        }
        if let Some((source, finding)) = &self.pending
            && source.is_none_or(in_scope)
        {
            blockers.push(finding.clone());
        }
    }
}

/// Before publication the approval binds the exact frames, including rights.
/// Once withdrawal is durable, rotation cannot retract it or erase residuals.
/// An additional relevant record must not silently extend the approved closure.
pub(in crate::deletion) fn revalidate_journal(
    deployment: &ReferenceDeployment,
    plan: &DeletionPlan,
    digest: ContentDigest,
    durable: bool,
    cx: &ReplayCx,
) -> Result<(), DeletionError> {
    let journal = Journal::read(deployment, cx)?;
    let mut blockers = Vec::new();
    let mut current = Vec::new();
    journal.project(
        |d| {
            plan.deletable
                .binary_search_by_key(&d, |o| o.digest)
                .is_ok()
                || plan.retained.binary_search_by_key(&d, |o| o.digest).is_ok()
        },
        &mut blockers,
        &mut current,
    );
    let approved = plan
        .unknown_copies
        .iter()
        .filter(|f| f.kind == JOURNAL_KIND);
    if durable {
        let subjects: BTreeSet<_> = approved.map(|f| &f.subject).collect();
        if !blockers.is_empty() || current.iter().any(|f| !subjects.contains(&f.subject)) {
            return Err(DeletionError::Incomplete {
                detail: "observer custody changed after withdrawal, reconcile before cleanup"
                    .to_owned(),
            });
        }
    } else {
        current.sort();
        if !blockers.is_empty() || !current.iter().eq(approved) {
            return Err(DeletionError::StalePlan(digest));
        }
    }
    Ok(())
}

#[derive(Debug, Default)]
pub(super) struct Group {
    count: usize,
    pub(super) beats: BTreeMap<ContentDigest, Beat>,
}

#[derive(Debug)]
pub(super) struct Beat {
    source: ContentDigest,
    residual: Option<Finding>,
}

impl Group {
    pub(super) fn record(
        &mut self,
        batch: &EvidenceDeltaBatch,
        digest: ContentDigest,
        event: &RetainedObserverEvent,
    ) -> Result<(), DeletionError> {
        self.count = batch.deltas.len().max(batch.children.len());
        let Some(beat) = event.event.receipt() else {
            return Ok(());
        };
        use ObserverExecutionTier::{ExternalCloudApi, LocalPureRustFmpk, OwnerHostedLanSidecar};
        use ProviderRetentionClass::{
            ExternalContractualZdr, ExternalLoggingEnabled, ExternalOptOutRequestedNoZdr,
            LocalInProcessNone, OwnerLanNoThirdParty,
        };
        let kind = match (beat.lineage.tier, beat.provider_retention_contract) {
            (LocalPureRustFmpk, LocalInProcessNone) => None,
            (OwnerHostedLanSidecar, OwnerLanNoThirdParty) => Some("owner_lan_observer"),
            (
                ExternalCloudApi,
                ExternalContractualZdr | ExternalLoggingEnabled | ExternalOptOutRequestedNoZdr,
            ) => Some("external_observer_egress"),
            _ => return Err(DeletionError::RecordMismatch),
        };
        // Lineage allows arbitrary printable ASCII. Do not copy URLs, paths,
        // query strings or assignment-like provider labels into durable findings.
        let provider = if fss_core::validate_id(&beat.lineage.provider_id).is_ok() {
            beat.lineage.provider_id.as_str()
        } else {
            "redacted"
        };
        let residual = kind.map(|kind| Finding {
            kind: kind.to_owned(),
            subject: digest.to_text(),
            detail: format!(
                "source={} provider_id={} endpoint=not_retained session_id={} memory_epoch={} \
                 provider_log_id=not_retained provider_logging_opt_out_requested={} \
                 provider_cache_opt_out_requested={} provider_retention_contract={} \
                 stateful_memory_active={} remote_erasure=not_proven",
                beat.source_frame_digest,
                provider,
                beat.session_id,
                beat.memory_epoch,
                beat.provider_logging_opt_out_requested,
                beat.provider_cache_opt_out_requested,
                beat.provider_retention_contract.as_str(),
                beat.stateful_memory_active,
            ),
        });
        self.beats.insert(
            digest,
            Beat {
                source: beat.source_frame_digest,
                residual,
            },
        );
        Ok(())
    }

    pub(super) fn edge(&self, owned: impl Fn(ContentDigest) -> bool) -> Option<ContentDigest> {
        if self.beats.len() != self.count || !self.beats.values().all(|beat| owned(beat.source)) {
            return None;
        }
        self.beats.values().map(|beat| beat.source).min()
    }
}

impl Universe {
    pub(super) fn owned_source(
        &self,
        source: ContentDigest,
        via: &[Option<ContentDigest>],
    ) -> bool {
        !self.protected_audit.contains(&source)
            && self.holders.get(&source).is_some_and(|holders| {
                !holders.is_empty()
                    && holders
                        .iter()
                        .all(|h| via[*h].is_some() && !self.units[*h].authority)
            })
    }

    pub(super) fn observer_findings(
        &self,
        via: &[Option<ContentDigest>],
        deletable: &BTreeSet<ContentDigest>,
        retained: &BTreeMap<ContentDigest, &'static str>,
        blockers: &mut Vec<Finding>,
        unknown: &mut Vec<Finding>,
    ) {
        for (&index, group) in &self.observers {
            let mut blocked = via[index].is_some()
                && (group.edge(|source| deletable.contains(&source)).is_none()
                    || group.beats.keys().any(|digest| !deletable.contains(digest)));
            for beat in group.beats.values() {
                if !deletable.contains(&beat.source) && !retained.contains_key(&beat.source) {
                    continue;
                }
                if let Some(residual) = &beat.residual {
                    unknown.push(residual.clone());
                }
                blocked |= via[index].is_none() && self.owned_source(beat.source, via);
            }
            if blocked {
                blockers.push(Finding {
                    kind: "shared_observer_batch".to_owned(),
                    subject: self.units[index].id.clone(),
                    detail: "observer batch cannot be removed without touching shared content or lifecycle records".to_owned(),
                });
            }
        }
    }
}
