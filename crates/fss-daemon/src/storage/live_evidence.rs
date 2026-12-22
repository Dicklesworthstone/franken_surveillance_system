#![forbid(unsafe_code)]
//! Root-last custody for complete native live explanation preimages.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use fss_core::{ContentDigest, EventHypothesis, RegionTree, SensorId};
use fss_pack::{
    PACK_KIND_METADATA, PACK_RECORD_OVERHEAD_LEN, PackError, PackObjectInput, PackReadBudget,
    PackStore,
};
use fss_projection_store::CombinerError;
use fss_reference::deletion::ReferenceDeletionAuthority;
use fss_reference::ingest::privacy_mask::{MaskBinding, PrivacyMaskError};
use fss_reference::retained_source::native::verify_observation_privacy;
use fss_runtime::authority::AuthorityCx;

use super::StorageEngine;
use crate::error::DaemonError;
use crate::perception::{MAX_PERCEPTION_EVIDENCE_BYTES, PreparedPerceptionEvidence};

/// Process-local custody token; only the pack owner that staged these bytes can publish them.
/// The verification allowance belongs to this token and cannot refill per event or dependency.
pub(crate) struct RetainedPerceptionEvidence {
    owner: Arc<PackStore>,
    prepared: PreparedPerceptionEvidence,
    privacy: Vec<(SensorId, ContentDigest)>,
    budget: PackReadBudget,
}

impl RetainedPerceptionEvidence {
    /// Exact observed sensors are independent of optional contextual clock receipts.
    pub(crate) fn event_sensors(
        &self,
        event: &EventHypothesis,
    ) -> Result<Vec<SensorId>, DaemonError> {
        self.prepared.event_sensors(event)
    }
}

impl StorageEngine {
    /// Retains the complete admitted epoch before any event revision may name its proof root.
    /// Failed or cancelled staging leaves only immutable metadata, never a published event.
    pub(crate) fn retain_perception_evidence(
        &self,
        prepared: PreparedPerceptionEvidence,
        bindings: &BTreeMap<SensorId, MaskBinding>,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<RetainedPerceptionEvidence, DaemonError> {
        // Account record framing before the first write. The same allowance also pays for
        // any prior-epoch privacy lineage that the final publication fence has to resolve.
        let minimum_read_bytes = prepared
            .objects()
            .iter()
            .try_fold(0_usize, |total, (_, bytes)| {
                total
                    .checked_add(bytes.len())
                    .and_then(|value| value.checked_add(PACK_RECORD_OVERHEAD_LEN))
            })
            .ok_or(DaemonError::EventHistoryBudgetExhausted)?;
        if minimum_read_bytes > MAX_PERCEPTION_EVIDENCE_BYTES {
            return Err(DaemonError::EventHistoryBudgetExhausted);
        }
        if prepared.has_events() {
            let gate = Arc::clone(&self.retention_gate);
            let _guard = gate.lock().map_err(|_| DaemonError::LockPoisoned {
                component: "retention_gate",
            })?;
            checkpoint(cx, tree)?;
            self.require_native_explanation_deletion_authority(&_guard)?;
            self.require_current_privacy_bindings(bindings)?;
            for observation in prepared.observations() {
                let sensor = SensorId::parse(&observation.sensor_id)?;
                if !bindings.contains_key(&sensor) {
                    return Err(PrivacyMaskError::InvalidRecord.into());
                }
            }
            for digest in prepared.references() {
                checkpoint(cx, tree)?;
                self.require_live_evidence_available(*digest, &_guard)?;
            }
            for (digest, bytes) in prepared.objects() {
                checkpoint(cx, tree)?;
                if let Some(location) = self.pack_store.lookup(digest)?
                    && (location.object_kind != PACK_KIND_METADATA
                        || location.len != bytes.len() as u64)
                {
                    return Err(invalid(
                        "live explanation object has incompatible retained metadata",
                    ));
                }
            }
            if !prepared.objects().is_empty() && self.is_quota_pinned() {
                return Err(DaemonError::StorageQuotaPinned {
                    pinned_bytes: self.pinned_bytes.load(Ordering::Acquire),
                    cap_bytes: self.retention_config.max_total_deployment_bytes,
                });
            }
            for chunk in prepared.objects().chunks(128) {
                checkpoint(cx, tree)?;
                let inputs: Vec<_> = chunk
                    .iter()
                    .map(|(digest, bytes)| {
                        PackObjectInput::with_digest(PACK_KIND_METADATA, 0, bytes, *digest)
                    })
                    .collect();
                self.pack_store
                    .append_batch_with_authority(cx, tree, &inputs)?;
            }
            checkpoint(cx, tree)?;
        } else {
            // Keep the existing unmatched-epoch/probe lineage path without requiring
            // a live decision or fabricating a new source observation.
            self.retain_perception_privacy_objects(prepared.objects(), bindings, cx, tree)?;
            checkpoint(cx, tree)?;
        }
        Ok(RetainedPerceptionEvidence {
            owner: Arc::clone(&self.pack_store),
            prepared,
            privacy: bindings
                .iter()
                .map(|(sensor, binding)| (sensor.clone(), binding.digest()))
                .collect(),
            budget: PackReadBudget::new(MAX_PERCEPTION_EVIDENCE_BYTES as u64),
        })
    }

    /// Runs under the event writer's retention/forward-publication gate. This closes the gap
    /// between staging and event publication without granting proof objects their own catalog
    /// authority, and does not widen source retention policy for held or indeterminate events.
    pub(super) fn require_current_live_evidence(
        &self,
        retained: &RetainedPerceptionEvidence,
        events: &[(&EventHypothesis, Vec<SensorId>)],
        bindings: &BTreeMap<SensorId, MaskBinding>,
        deletions: &ReferenceDeletionAuthority,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<(), DaemonError> {
        checkpoint(cx, tree)?;
        if !Arc::ptr_eq(&self.pack_store, &retained.owner)
            || retained.privacy.len() != bindings.len()
            || retained.privacy.iter().any(|(sensor, digest)| {
                bindings
                    .get(sensor)
                    .is_none_or(|binding| binding.digest() != *digest)
            })
        {
            return Err(invalid(
                "live explanation custody belongs to another owner or privacy epoch",
            ));
        }
        retained.prepared.require_events(events)?;
        if retained.prepared.has_events() {
            self.require_native_explanation_deletion_authority(deletions)?;
        }
        self.require_current_privacy_bindings(bindings)?;
        for digest in retained.prepared.references() {
            checkpoint(cx, tree)?;
            self.require_live_evidence_available(*digest, deletions)?;
        }

        // Rehash every complete immutable object once. The bounded cache also prevents
        // repeated matches from rereading the same prior-epoch privacy proof.
        let mut verified = BTreeMap::new();
        for (digest, expected) in retained.prepared.objects() {
            checkpoint(cx, tree)?;
            let bytes = self.read_live_evidence_metadata(
                *digest,
                expected.len(),
                &retained.budget,
                deletions,
                cx,
                tree,
            )?;
            if &bytes != expected {
                return Err(invalid(
                    "live explanation retained bytes changed before publication",
                ));
            }
            verified.insert(*digest, bytes);
        }
        for observation in retained.prepared.observations() {
            checkpoint(cx, tree)?;
            let sensor = SensorId::parse(&observation.sensor_id)?;
            let binding = bindings
                .get(&sensor)
                .ok_or(PrivacyMaskError::InvalidRecord)?;
            let mut read_error = None;
            let privacy = verify_observation_privacy(observation, binding, |digest, maximum| {
                let result = (|| {
                    checkpoint(cx, tree)?;
                    self.require_live_evidence_available(digest, deletions)?;
                    if let Some(bytes) = verified.get(&digest) {
                        if bytes.len() > maximum {
                            return Err(invalid(
                                "live privacy preimage exceeds its declared bound",
                            ));
                        }
                        return Ok(bytes.clone());
                    }
                    let bytes = self.read_live_evidence_metadata(
                        digest,
                        maximum,
                        &retained.budget,
                        deletions,
                        cx,
                        tree,
                    )?;
                    verified.insert(digest, bytes.clone());
                    Ok(bytes)
                })();
                match result {
                    Ok(bytes) => Ok(bytes),
                    Err(error) => {
                        read_error = Some(error);
                        Err(PrivacyMaskError::InvalidRecord)
                    }
                }
            });
            if let Some(error) = read_error {
                return Err(error);
            }
            let privacy = privacy?;
            for digest in privacy.referenced_digests {
                checkpoint(cx, tree)?;
                self.require_live_evidence_available(digest, deletions)?;
            }
        }
        checkpoint(cx, tree)?;
        self.require_current_privacy_bindings(bindings)?;
        Ok(())
    }

    fn require_native_explanation_deletion_authority(
        &self,
        deletions: &ReferenceDeletionAuthority,
    ) -> Result<(), DaemonError> {
        if !deletions.is_verified() {
            return Err(invalid(
                "unverified reference deletion history prevents native live explanation publication",
            ));
        }
        Ok(())
    }

    fn require_live_evidence_available(
        &self,
        digest: ContentDigest,
        deletions: &ReferenceDeletionAuthority,
    ) -> Result<(), DaemonError> {
        self.require_native_explanation_deletion_authority(deletions)?;
        if !deletions.is_available(digest) {
            return Err(invalid(
                "live explanation cites committed reference deletion authority",
            ));
        }
        if self.pack_store.object_tombstone(&digest)?.is_some() {
            return Err(invalid(
                "live explanation cites permanently deleted evidence",
            ));
        }
        Ok(())
    }

    pub(super) fn read_live_evidence_metadata(
        &self,
        digest: ContentDigest,
        maximum: usize,
        budget: &PackReadBudget,
        deletions: &ReferenceDeletionAuthority,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<Vec<u8>, DaemonError> {
        checkpoint(cx, tree)?;
        self.require_live_evidence_available(digest, deletions)?;
        let location = self
            .pack_store
            .lookup(&digest)?
            .ok_or_else(|| invalid("live explanation immutable preimage is unavailable"))?;
        if location.object_kind != PACK_KIND_METADATA || location.len > maximum as u64 {
            return Err(invalid(
                "live explanation preimage exceeds its kind or byte bound",
            ));
        }
        self.pack_store
            .read_verified_with_budget(&digest, budget)
            .map_err(|error| match error {
                PackError::ReadLimitExceeded { .. } => DaemonError::EventHistoryBudgetExhausted,
                error => error.into(),
            })
    }
}

fn checkpoint(cx: &AuthorityCx, tree: &RegionTree) -> Result<(), DaemonError> {
    if cx.is_cancel_requested(tree)? {
        return Err(CombinerError::Cancelled.into());
    }
    Ok(())
}

fn invalid(reason: &'static str) -> DaemonError {
    CombinerError::InvalidProposal(reason).into()
}

#[cfg(test)]
mod tests;
