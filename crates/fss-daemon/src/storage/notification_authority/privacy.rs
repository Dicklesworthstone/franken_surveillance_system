#![forbid(unsafe_code)]
//! Current canonical mask authority must match the source-bound model/cascade derivatives.

use fss_core::{CanonicalDecoder, Plane, StreamId};
use fss_projection_store::FAMILY_PRIVACY_MASK_POLICY;
use fss_reference::ingest::privacy_mask::{
    MASK_LINEAGE_DOMAIN, MaskBinding, PrivacyMaskPolicy, RetainedMaskPolicy, lineage_bytes,
};

use super::custody::SourceFrame;
use super::*;
use crate::perception::PerceptionPrivacyReceipt;

impl StorageEngine {
    /// Reconstructs mask authority from complete canonical history, refusing projection-only
    /// NoPolicy claims, removed/rebound policy objects, and unavailable policy bytes.
    pub(super) fn notification_privacy_bindings(
        &self,
        sensors: &[SensorId],
        history: &PublishedCanonicalBatchSet,
        budget: &PackReadBudget,
        deletions: &ReferenceDeletionAuthority,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<BTreeMap<SensorId, MaskBinding>, DaemonError> {
        let mut bindings = sensors
            .iter()
            .cloned()
            .map(|sensor| (sensor, MaskBinding::NoPolicy))
            .collect::<BTreeMap<_, _>>();
        let mut declared = BTreeSet::new();
        // Keep the exact current delta, including its witness and original declaration.
        // ObjectRevision alone cannot grant migration compatibility to a later alias.
        let current_deltas = history
            .selection
            .batches
            .iter()
            .flat_map(|(batch, _)| &batch.deltas)
            .map(|delta| (delta.object_id.clone(), delta))
            .collect::<BTreeMap<_, _>>();
        // Reusing a policy object's identity for another family/sensor cannot silently
        // turn a previously governed sensor into NoPolicy. There is no native policy
        // removal contract in this path, so such rebinding is an explicit refusal.
        for (batch, _) in &history.selection.batches {
            for delta in batch
                .deltas
                .iter()
                .filter(|delta| delta.family == FAMILY_PRIVACY_MASK_POLICY)
            {
                if cx.is_cancel_requested(tree)? {
                    return Err(fss_projection_store::CombinerError::Cancelled.into());
                }
                let ProjectionRecordPayload::PrivacyMask(previous) = self
                    .notification_history_record(delta, budget, deletions)?
                    .payload
                else {
                    return Err(invalid(
                        "native notification privacy history has a mismatched payload family",
                    ));
                };
                if !bindings.contains_key(&previous.sensor_id) {
                    continue;
                }
                let current = current_deltas
                    .get(&delta.object_id)
                    .filter(|current| {
                        current.family == FAMILY_PRIVACY_MASK_POLICY
                            && current.plane == Plane::Authority
                    })
                    .ok_or_else(|| {
                        invalid(
                            "native notification privacy authority object was removed or rebound",
                        )
                    })?;
                let ProjectionRecordPayload::PrivacyMask(now) = self
                    .notification_history_record(current, budget, deletions)?
                    .payload
                else {
                    return Err(invalid(
                        "native notification current privacy object has a mismatched payload family",
                    ));
                };
                if now.sensor_id != previous.sensor_id {
                    return Err(invalid(
                        "native notification privacy authority object changed sensor identity",
                    ));
                }
            }
        }
        // A cache miss cannot establish NoPolicy. Consult the complete canonical inventory,
        // including policy objects omitted from an otherwise matching projection snapshot.
        for current in current_deltas
            .values()
            .filter(|current| current.family == FAMILY_PRIVACY_MASK_POLICY)
        {
            if cx.is_cancel_requested(tree)? {
                return Err(fss_projection_store::CombinerError::Cancelled.into());
            }
            let ProjectionRecordPayload::PrivacyMask(mask) = self
                .notification_history_record(current, budget, deletions)?
                .payload
            else {
                return Err(invalid(
                    "native notification privacy authority has a mismatched payload family",
                ));
            };
            if !bindings.contains_key(&mask.sensor_id) {
                continue;
            }
            if current.plane != Plane::Authority
                || current.new_generation == 0
                || !declared.insert(mask.sensor_id.clone())
            {
                return Err(invalid(
                    "native notification privacy authority is ambiguous or invalid",
                ));
            }
            let bytes = self.notification_policy_metadata(mask.policy_digest, budget, deletions)?;
            let policy = PrivacyMaskPolicy::from_bytes(&bytes, mask.policy_digest)?;
            if policy.sensor_id() != &mask.sensor_id {
                return Err(invalid(
                    "native notification privacy policy belongs to another sensor",
                ));
            }
            bindings.insert(
                mask.sensor_id,
                MaskBinding::Policy(Box::new(RetainedMaskPolicy {
                    policy,
                    digest: mask.policy_digest,
                    generation: current.new_generation,
                })),
            );
        }
        self.require_current_privacy_bindings(&bindings)?;
        Ok(bindings)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn notification_privacy(
        &self,
        event: &EventHypothesis,
        sensors: &[SensorId],
        frames: &BTreeMap<(SensorId, ContentDigest), SourceFrame>,
        history: &PublishedCanonicalBatchSet,
        budget: &PackReadBudget,
        deletions: &ReferenceDeletionAuthority,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<ContentDigest, DaemonError> {
        let bindings = self.notification_privacy_bindings(
            sensors, history, budget, deletions, cx, tree,
        )?;
        let mut lineage = BTreeMap::<
            (SensorId, ContentDigest),
            (BTreeSet<String>, BTreeSet<ContentDigest>),
        >::new();
        if bindings
            .values()
            .any(|binding| matches!(binding, MaskBinding::Policy(_)))
        {
            for digest in &event.model_receipts {
                if cx.is_cancel_requested(tree)? {
                    return Err(fss_projection_store::CombinerError::Cancelled.into());
                }
                // No-policy camera receipts need not have retained privacy metadata. They
                // cannot satisfy a masked camera's required derivative proof below.
                let Some(location) = self.pack_store.lookup(digest)? else {
                    continue;
                };
                if location.object_kind != PACK_KIND_METADATA
                    || location.len > MAX_METADATA_OBJECT_BYTES
                {
                    continue;
                }
                let bytes = self.notification_metadata(*digest, budget)?;
                let mut decoder = CanonicalDecoder::new(&bytes);
                if decoder.text().ok() != Some(MASK_LINEAGE_DOMAIN) {
                    continue;
                }
                let label = decoder.text()?;
                if !matches!(label, "daemon_model_receipt" | "daemon_cascade_receipt") {
                    continue;
                }
                let base = decoder.digest()?;
                let frame_digest = decoder.digest()?;
                decoder.ensure_finished()?;
                if lineage_bytes(label, base, frame_digest) != bytes {
                    return Err(invalid(
                        "native notification privacy lineage is not canonical",
                    ));
                }
                let frame_bytes = self.notification_metadata(frame_digest, budget)?;
                let receipt = decode_frame(&frame_bytes, frame_digest)?;
                let key = (receipt.sensor_id.clone(), receipt.source_digest);
                let Some(source) = frames.get(&key) else {
                    continue;
                };
                let Some(MaskBinding::Policy(binding)) = bindings.get(&receipt.sensor_id) else {
                    continue;
                };
                if receipt.policy_digest != binding.digest
                    || receipt.policy_generation != binding.generation
                    || receipt.mask_binding_digest != bindings[&receipt.sensor_id].digest()
                    || receipt.dimensions != binding.policy.resolution()
                    || !matches!(receipt.channels, 1 | 3)
                    || receipt.stream_id.as_str() != source.stream_id
                    || receipt.stream_generation != source.stream_generation
                    || receipt.frame_sequence != source.sequence
                {
                    return Err(invalid(
                        "native notification derivative privacy policy or source generation is stale",
                    ));
                }
                let entry = lineage.entry(key).or_default();
                entry.0.insert(label.to_owned());
                entry.1.insert(frame_digest);
            }
        }
        let mut proof = CanonicalEncoder::new();
        proof.text("fss.daemon.native_notification_privacy.v1");
        proof.u64(bindings.len() as u64);
        for (sensor, binding) in &bindings {
            proof.text(sensor.as_str());
            proof.digest(binding.digest());
            proof.u64(binding.generation().unwrap_or(0));
        }
        proof.u64(frames.len() as u64);
        for (sensor, source) in frames.keys() {
            proof.text(sensor.as_str());
            proof.digest(*source);
            if matches!(bindings.get(sensor), Some(MaskBinding::Policy(_))) {
                let receipts = lineage.get(&(sensor.clone(), *source)).ok_or_else(|| {
                    invalid(
                        "native notification support lacks current retained privacy derivatives",
                    )
                })?;
                if receipts.0.len() != 2 || receipts.1.len() != 1 {
                    return Err(invalid(
                        "native notification model and cascade do not share one exact privacy derivative",
                    ));
                }
                for digest in &receipts.1 {
                    proof.digest(*digest);
                }
            }
        }
        self.require_current_privacy_bindings(&bindings)?;
        Ok(ContentDigest::sha256(&proof.finish_checked()?))
    }
}

fn decode_frame(
    bytes: &[u8],
    digest: ContentDigest,
) -> Result<PerceptionPrivacyReceipt, DaemonError> {
    let mut decoder = CanonicalDecoder::new(bytes);
    if decoder.text()? != "fss.canonical.v1" || decoder.text()? != "fss.daemon.privacy_frame.v1" {
        return Err(invalid(
            "native notification privacy receipt has the wrong canonical domain",
        ));
    }
    let receipt = PerceptionPrivacyReceipt {
        sensor_id: SensorId::parse(decoder.text()?)?,
        stream_id: StreamId::parse(decoder.text()?)?,
        stream_generation: decoder.u64()?,
        frame_sequence: decoder.u64()?,
        source_digest: decoder.digest()?,
        dimensions: [decoder.u32()?, decoder.u32()?],
        channels: decoder.tag()?,
        policy_digest: decoder.digest()?,
        policy_generation: decoder.u64()?,
        mask_binding_digest: decoder.digest()?,
        masked_pixels_digest: decoder.digest()?,
        receipt_digest: digest,
    };
    decoder.ensure_finished()?;
    if receipt.to_bytes()? != bytes {
        return Err(invalid(
            "native notification privacy receipt is not canonical",
        ));
    }
    Ok(receipt)
}
