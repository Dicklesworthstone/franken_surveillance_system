#![forbid(unsafe_code)]
//! A retained beat is a downstream reference, not a second owner of its input.
//! Coalescing must never convert an unrelated beat or reset into deletion authority.

use super::{
    BTreeMap, BTreeSet, ContentDigest, DeletionError, EvidenceDeltaBatch, Finding, Universe,
};
use crate::observer_cognition::retained::{OBSERVER_EVENT_FAMILY, RetainedObserverEvent};
use fss_core::{EvidenceDelta, ObserverExecutionTier, ProviderRetentionClass};

pub(super) fn candidate(delta: &EvidenceDelta) -> bool {
    delta.family == OBSERVER_EVENT_FAMILY
        || delta.object_id.as_str().starts_with("obj:observer-event:")
        || delta.delta_id.starts_with("delta:observer-event:")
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
