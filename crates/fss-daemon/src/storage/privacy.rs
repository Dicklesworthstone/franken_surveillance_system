#![forbid(unsafe_code)]
//! Bounded reads of the canonical privacy authority consumed by native footage viewing.

use std::collections::BTreeMap;
use std::sync::Arc;

use fss_core::{
    CanonicalEncoder, CaptureInterval, ContentDigest, EvidenceDelta, MAX_SENSOR_REGIONS, Plane,
    RegionTree, SensorId, TimestampNs,
};
use fss_pack::{
    PACK_KIND_METADATA, PACK_KIND_RAW_PAYLOAD, PACK_RECORD_OVERHEAD_LEN, PackObjectInput,
    PackReadBudget,
};
use fss_projection_store::{
    CommitProposal, FAMILY_PRIVACY_MASK_POLICY, OwnedPackObject, PrivacyMaskPayload,
    ProjectionRecordPayload,
};
use fss_reference::ingest::privacy_mask::{
    MAX_MASK_POLICY_BYTES, MaskBinding, PrivacyMaskError, PrivacyMaskPolicy, RetainedMaskPolicy,
    mask_object_id,
};
use fss_runtime::authority::AuthorityCx;

use super::StorageEngine;
use crate::error::DaemonError;

/// One admission and one final observation per sensor, including record framing.
/// The caller shares this non-refillable allowance across both observations.
pub(crate) const MAX_PRIVACY_READ_BYTES: u64 =
    (2 * MAX_SENSOR_REGIONS * (MAX_MASK_POLICY_BYTES + PACK_RECORD_OVERHEAD_LEN)) as u64;

const MAX_PRIVACY_PROOF_OBJECTS: usize = 3 + 3 * 8_192;
const MAX_PRIVACY_PROOF_BYTES: usize = 16 * 1024 * 1024;

enum PerceptionRefusalKind {
    Privacy,
    EventHistoryBudget,
}

impl StorageEngine {
    /// Persists a canonical `PrivacyMaskPolicy` in the pack store and publishes its
    /// `FAMILY_PRIVACY_MASK_POLICY` authority delta through the canonical combiner, returning
    /// the newly committed mask generation.
    pub(crate) fn declare_privacy_mask(
        &self,
        policy: &PrivacyMaskPolicy,
        now: TimestampNs,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<u64, DaemonError> {
        let policy_bytes = policy.to_bytes();
        if policy_bytes.len() > MAX_MASK_POLICY_BYTES {
            return Err(PrivacyMaskError::InvalidRecord.into());
        }
        let policy_digest = policy.digest();
        let sensor = policy.sensor_id();
        let object_id = mask_object_id(sensor)?;
        let gate = Arc::clone(&self.retention_gate);
        let _guard = gate.lock().map_err(|_| DaemonError::LockPoisoned {
            component: "retention_gate",
        })?;
        let (prior_generation, generation) = self.next_object_generation(&object_id)?;
        let payload_bytes = ProjectionRecordPayload::PrivacyMask(PrivacyMaskPayload {
            sensor_id: sensor.clone(),
            policy_digest,
        })
        .encode_bytes()?;
        let payload_digest = ContentDigest::sha256(&payload_bytes);
        let request = format!(
            "privacy-mask:{}:{}:{generation}:{}:{}",
            FAMILY_PRIVACY_MASK_POLICY,
            sensor.as_str(),
            policy_digest.to_text(),
            payload_digest.to_text(),
        );
        let validity = CaptureInterval::point(now);
        self.combiner.submit_with_authority(
            cx,
            tree,
            CommitProposal {
                request_digest: ContentDigest::sha256(request.as_bytes()),
                sensor_scope: sensor.as_str().to_owned(),
                objects: vec![
                    OwnedPackObject::with_digest(
                        PACK_KIND_METADATA,
                        0,
                        policy_bytes,
                        policy_digest,
                    ),
                    OwnedPackObject::with_digest(
                        PACK_KIND_METADATA,
                        0,
                        payload_bytes,
                        payload_digest,
                    ),
                ],
                deltas: vec![EvidenceDelta {
                    delta_id: format!(
                        "privacy-mask:{}:{}:{generation}",
                        FAMILY_PRIVACY_MASK_POLICY,
                        sensor.as_str()
                    ),
                    family: FAMILY_PRIVACY_MASK_POLICY.to_owned(),
                    object_id: object_id.clone(),
                    prior_generation,
                    new_generation: generation,
                    validity,
                    plane: Plane::Authority,
                    payload_digest,
                    witness_digest: None,
                    operation_id: None,
                }],
                batch_id_prefix: "privacy-mask".to_owned(),
            },
        )?;
        self.record_object_generation(object_id, generation)?;
        Ok(generation)
    }

    /// Resolves all requested sensors from one immutable projection snapshot. Absence is an
    /// explicit NoPolicy binding; damaged, deleted, oversized or cross-sensor policy objects
    /// are refusals. No decoded source pixels are read or copied by this operation.
    pub(crate) fn resolve_privacy_bindings(
        &self,
        sensors: &[SensorId],
        budget: &PackReadBudget,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<BTreeMap<SensorId, MaskBinding>, DaemonError> {
        if sensors.len() > MAX_SENSOR_REGIONS {
            return Err(PrivacyMaskError::InvalidRecord.into());
        }
        let projection = self
            .projection
            .try_snapshot_latest()
            .map_err(|_| PrivacyMaskError::InvalidRecord)?;
        let reader = self.pack_store.reader();
        let mut bindings = BTreeMap::new();
        for sensor in sensors {
            if cx.is_cancel_requested(tree)? {
                return Err(fss_projection_store::CombinerError::Cancelled.into());
            }
            if bindings.contains_key(sensor) {
                return Err(PrivacyMaskError::InvalidRecord.into());
            }
            let binding = match projection.get_privacy_mask(sensor) {
                None => MaskBinding::NoPolicy,
                Some(retained) => {
                    if &retained.sensor_id != sensor || retained.generation == 0 {
                        return Err(PrivacyMaskError::InvalidRecord.into());
                    }
                    let location = reader
                        .lookup(&retained.policy_digest)
                        .map_err(|_| PrivacyMaskError::InvalidRecord)?
                        .ok_or(PrivacyMaskError::InvalidRecord)?;
                    if (location.object_kind != PACK_KIND_METADATA
                        && !(location.object_kind == PACK_KIND_RAW_PAYLOAD
                            && self.migration_basis.as_ref().is_some_and(|basis| {
                                basis.admits_metadata(retained.policy_digest)
                            })))
                        || location.len > MAX_MASK_POLICY_BYTES as u64
                    {
                        return Err(PrivacyMaskError::InvalidRecord.into());
                    }
                    let bytes = reader
                        .read_verified_with_budget(&retained.policy_digest, budget)
                        .map_err(|_| PrivacyMaskError::InvalidRecord)?;
                    let policy = PrivacyMaskPolicy::from_bytes(&bytes, retained.policy_digest)?;
                    if policy.sensor_id() != sensor {
                        return Err(PrivacyMaskError::InvalidRecord.into());
                    }
                    MaskBinding::Policy(Box::new(RetainedMaskPolicy {
                        policy,
                        digest: retained.policy_digest,
                        generation: retained.generation,
                    }))
                }
            };
            bindings.insert(sensor.clone(), binding);
        }
        if cx.is_cancel_requested(tree)? {
            return Err(fss_projection_store::CombinerError::Cancelled.into());
        }
        Ok(bindings)
    }

    /// Resolves a health sample's current authority at frame admission. Cache verified
    /// policy bytes only for this sensor's bounded poll burst. Each frame observes the
    /// live projection and tombstone under the same gate as forwarded policy writes.
    pub(crate) fn health_frame_binding<'a>(
        &self,
        sensor: &SensorId,
        cached: &'a mut BTreeMap<SensorId, MaskBinding>,
        budget: &PackReadBudget,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<&'a MaskBinding, DaemonError> {
        let _guard = self
            .retention_gate
            .lock()
            .map_err(|_| DaemonError::LockPoisoned {
                component: "retention_gate",
            })?;
        if cx.is_cancel_requested(tree)? {
            return Err(fss_projection_store::CombinerError::Cancelled.into());
        }
        if !cached.contains_key(sensor) || self.require_current_privacy_bindings(cached).is_err() {
            // A failed refresh must never leave the previous binding available.
            cached.clear();
            *cached =
                self.resolve_privacy_bindings(std::slice::from_ref(sensor), budget, cx, tree)?;
        }
        cached
            .get(sensor)
            .ok_or_else(|| PrivacyMaskError::InvalidRecord.into())
    }

    /// Reobserves policy custody and exact generations before derived evidence is published.
    /// Unrelated canonical commits do not invalidate unchanged privacy authority.
    pub(crate) fn revalidate_privacy_bindings(
        &self,
        expected: &BTreeMap<SensorId, MaskBinding>,
        budget: &PackReadBudget,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<(), DaemonError> {
        let sensors: Vec<_> = expected.keys().cloned().collect();
        let observed = self.resolve_privacy_bindings(&sensors, budget, cx, tree)?;
        if &observed != expected {
            return Err(PrivacyMaskError::InvalidRecord.into());
        }
        Ok(())
    }

    /// Called while the existing retention/forward-publication gate is held. This last
    /// in-memory check closes the gap between custody reread and event commit without
    /// spending a fresh read allowance or invalidating unrelated ledger progress.
    pub(super) fn require_current_privacy_bindings(
        &self,
        expected: &BTreeMap<SensorId, MaskBinding>,
    ) -> Result<(), DaemonError> {
        let projection = self
            .projection
            .try_snapshot_latest()
            .map_err(|_| PrivacyMaskError::InvalidRecord)?;
        for (sensor, binding) in expected {
            let matches = match (binding, projection.get_privacy_mask(sensor)) {
                (MaskBinding::NoPolicy, None) => true,
                (MaskBinding::Policy(before), Some(now)) => {
                    &now.sensor_id == sensor
                        && now.generation == before.generation
                        && now.policy_digest == before.digest
                        && self
                            .pack_store
                            .object_tombstone(&before.digest)
                            .map_err(|_| PrivacyMaskError::InvalidRecord)?
                            .is_none()
                }
                _ => false,
            };
            if !matches {
                return Err(PrivacyMaskError::InvalidRecord.into());
            }
        }
        Ok(())
    }

    /// Retains verified bounded proof objects before an event or probe receipt can name them.
    /// Partial failure leaves only immutable metadata, never a successful observation receipt.
    pub(crate) fn retain_perception_privacy_objects(
        &self,
        objects: &[(ContentDigest, Vec<u8>)],
        bindings: &BTreeMap<SensorId, MaskBinding>,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<(), DaemonError> {
        if objects.len() > MAX_PRIVACY_PROOF_OBJECTS {
            return Err(PrivacyMaskError::InvalidRecord.into());
        }
        let mut total = 0_usize;
        for (digest, bytes) in objects {
            total = total
                .checked_add(bytes.len())
                .filter(|size| *size <= MAX_PRIVACY_PROOF_BYTES)
                .ok_or(PrivacyMaskError::InvalidRecord)?;
            if bytes.is_empty() || ContentDigest::sha256(bytes) != *digest {
                return Err(PrivacyMaskError::InvalidRecord.into());
            }
        }
        let gate = std::sync::Arc::clone(&self.retention_gate);
        let _guard = gate.lock().map_err(|_| DaemonError::LockPoisoned {
            component: "retention_gate",
        })?;
        self.require_current_privacy_bindings(bindings)?;
        if !objects.is_empty() && self.is_quota_pinned() {
            return Err(DaemonError::StorageQuotaPinned {
                pinned_bytes: self.pinned_bytes.load(std::sync::atomic::Ordering::Acquire),
                cap_bytes: self.retention_config.max_total_deployment_bytes,
            });
        }
        for chunk in objects.chunks(128) {
            if cx.is_cancel_requested(tree)? {
                return Err(fss_projection_store::CombinerError::Cancelled.into());
            }
            let inputs: Vec<_> = chunk
                .iter()
                .map(|(digest, bytes)| {
                    PackObjectInput::with_digest(PACK_KIND_METADATA, 0, bytes, *digest)
                })
                .collect();
            self.pack_store
                .append_batch_with_authority(cx, tree, &inputs)?;
        }
        Ok(())
    }

    /// Records unavailable analytics without inventing a disconnect or a transport gap.
    /// Physical source liveness and health conflicts keep their independently observed values.
    pub(crate) fn record_perception_privacy_refusal(
        &mut self,
        sensors: &[(SensorId, String)],
        error_id: &str,
        now: TimestampNs,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<(), DaemonError> {
        self.record_perception_refusal(
            sensors,
            error_id,
            now,
            cx,
            tree,
            PerceptionRefusalKind::Privacy,
        )
    }

    /// Retains an explicit history-budget refusal without inventing a source gap or failure.
    pub(crate) fn record_perception_event_history_refusal(
        &mut self,
        sensors: &[(SensorId, String)],
        error_id: &str,
        now: TimestampNs,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<(), DaemonError> {
        self.record_perception_refusal(
            sensors,
            error_id,
            now,
            cx,
            tree,
            PerceptionRefusalKind::EventHistoryBudget,
        )
    }

    fn record_perception_refusal(
        &mut self,
        sensors: &[(SensorId, String)],
        error_id: &str,
        now: TimestampNs,
        cx: &AuthorityCx,
        tree: &RegionTree,
        kind: PerceptionRefusalKind,
    ) -> Result<(), DaemonError> {
        if sensors.len() > MAX_SENSOR_REGIONS || error_id.len() > 128 {
            return Err(PrivacyMaskError::InvalidRecord.into());
        }
        let (domain, retain_when_unobservable) = match kind {
            PerceptionRefusalKind::Privacy => ("fss.daemon.perception_privacy_refusal.v1", false),
            PerceptionRefusalKind::EventHistoryBudget => {
                ("fss.daemon.perception_event_history_refusal.v1", true)
            }
        };
        let snapshot = self.projection.try_snapshot_latest()?;
        for (sensor, zone) in sensors {
            let Some(coverage) = snapshot.get_coverage(sensor, zone) else {
                continue;
            };
            if coverage.status == fss_projection_store::CoverageStatus::NotObservable
                && !retain_when_unobservable
            {
                continue;
            }
            let liveness = snapshot.get_sensor_liveness(sensor);
            let state = liveness
                .map_or(fss_projection_store::SensorLivenessStatus::Unknown, |row| {
                    row.state
                });
            let last_seen_ns =
                liveness.map_or(coverage.window.earliest.min(now), |row| row.last_seen_ns);
            let mut witness = CanonicalEncoder::new();
            witness.text("fss.canonical.v1");
            witness.text(domain);
            witness.text(sensor.as_str());
            witness.text(error_id);
            witness.i128(now.0);
            witness.u64(snapshot.anchor().commit_sequence);
            witness.digest(snapshot.anchor().history_root);
            let bytes = witness.finish_checked()?;
            self.commit_health_coverage_and_liveness(
                sensor,
                &coverage.zone_id,
                fss_projection_store::CoverageStatus::NotObservable,
                state,
                coverage.active_gaps,
                coverage.health_conflicts,
                last_seen_ns,
                now,
                &bytes,
                cx,
                tree,
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
