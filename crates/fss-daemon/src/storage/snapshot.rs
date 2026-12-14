#![forbid(unsafe_code)]
//! Exact original-source readback for a snapshot selected by its executing owner.

#[cfg(test)]
mod tests;

use crate::storage_types::map_footage_adapter;
use fss_core::{ClockBasis, ObjectRevision};
use fss_ipc::SnapshotSourceReceipt;
use fss_ledger::ReceiptProofBudget;
use fss_pack::{
    DEFAULT_MAX_OBJECT_BYTES, MEDIA_FRAME_FLAG_DISCONTINUITY, MEDIA_FRAME_FLAG_KEYFRAME,
    MediaChunkView, PackReadBudget, VirtualRootRecord,
};
use fss_projection_store::{
    CombinerError, FAMILY_FOOTAGE_IMPORT, FootageImportPayload, ProjectedFootageImport,
    ProjectionAnchor,
};

use super::*;

const MAX_SNAPSHOT_IMPORTS: usize = 64;
const MAX_SNAPSHOT_METADATA_BYTES: u64 = 64 * 1024;
const MAX_SNAPSHOT_PACK_READ_BYTES: u64 = 256 * 1024 * 1024;

/// The source readback and the exact canonical head observed during that readback.
pub(crate) struct SnapshotSourceObservation {
    pub(crate) source: SnapshotSourceReceipt,
    pub(crate) anchor: ProjectionAnchor,
}

impl StorageEngine {
    /// Verifies custody of exactly `frame`, without publishing, repairing, or reviving it.
    ///
    /// The caller must first transfer any outstanding ring frames and finish the GOP
    /// publication. A different retained frame, a staged object, or a catalog-only root
    /// cannot substitute for this source. `None` means no verified matching source was
    /// found, not proof that the frame was never recorded. Exhausted bounds refuse.
    pub(crate) fn verify_snapshot_source(
        &self,
        frame: &CameraFrame,
        adapter: CameraAdapterKind,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<Option<SnapshotSourceObservation>, DaemonError> {
        let pack_budget = PackReadBudget::new(MAX_SNAPSHOT_PACK_READ_BYTES);
        let mut history_budget = ReceiptProofBudget::default();
        self.verify_snapshot_source_with_budget(
            frame,
            adapter,
            &pack_budget,
            &mut history_budget,
            cx,
            tree,
        )
    }

    /// Uses the caller's cumulative pack and history allowances. Observer admission shares
    /// its pack allowance with privacy proof reads and never refills it per source candidate.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn verify_snapshot_source_with_budget(
        &self,
        frame: &CameraFrame,
        adapter: CameraAdapterKind,
        pack_budget: &PackReadBudget,
        history_budget: &mut ReceiptProofBudget,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<Option<SnapshotSourceObservation>, DaemonError> {
        check_authority(cx, tree)?;
        if frame.stream_generation == 0
            || frame.sequence == 0
            || frame.encoded_payload.is_empty()
            || frame.encoded_payload.len() as u64 > DEFAULT_MAX_OBJECT_BYTES
            || ContentDigest::sha256(&frame.encoded_payload) != frame.source_digest
        {
            return Err(invalid("snapshot source frame identity is invalid"));
        }
        // The same gate covers canonical forwarding, retirement, and hold updates.
        // Store the observation anchor here; a later unrelated commit must not rebind it.
        let _retention = self
            .retention_gate
            .lock()
            .map_err(|_| DaemonError::LockPoisoned {
                component: "retention_gate",
            })?;
        check_authority(cx, tree)?;
        if !_retention.is_verified()
            || !_retention.is_available(frame.source_digest)
            || self.pack_store.object_tombstone(&frame.source_digest)?.is_some()
        {
            return Err(invalid("snapshot source is denied by deletion authority"));
        }
        let snapshot = self.projection.try_snapshot_latest()?;
        let anchor = snapshot.anchor();
        let (candidates, truncated) = snapshot.recent_footage_candidates(
            &frame.sensor_id,
            &frame.stream_id,
            frame.host_receive_ns,
            MAX_SNAPSHOT_IMPORTS,
        )?;
        for projected in candidates {
            check_authority(cx, tree)?;
            if projected.sensor_id != frame.sensor_id
                || projected.stream_id != frame.stream_id
                || !projected.completed
                || projected.adapter_kind != map_footage_adapter(adapter)
                || projected.capture_interval.latest.0 < frame.host_receive_ns
                || projected.capture_interval.earliest.0 > frame.host_receive_ns
                || projected.adapter_generation != format!("gen:{}", frame.stream_generation)
                || projected.adapter_id != format!("adapter:{}", adapter.as_str())
            {
                continue;
            }
            let publication = match self
                .combiner
                .verified_batch_at(projected.committed_sequence, *history_budget)
            {
                Ok(Some(publication)) => publication,
                Ok(None) => {
                    *history_budget = ReceiptProofBudget {
                        max_epochs: 0,
                        max_records: 0,
                        max_bytes: 0,
                    };
                    return Err(invalid("snapshot import lacks canonical publication"));
                }
                Err(error) => {
                    // An error may follow partial scanning. Do not refill that unreported
                    // work when another observer candidate uses the same tick allowance.
                    *history_budget = ReceiptProofBudget {
                        max_epochs: 0,
                        max_records: 0,
                        max_bytes: 0,
                    };
                    return Err(error.into());
                }
            };
            if publication.anchor != anchor {
                return Err(invalid("snapshot canonical and query anchors differ"));
            }
            let usage = publication.proof.usage;
            *history_budget = ReceiptProofBudget {
                max_epochs: history_budget
                    .max_epochs
                    .checked_sub(usage.epochs_scanned)
                    .ok_or_else(|| invalid("snapshot history epoch bound exceeded"))?,
                max_records: history_budget
                    .max_records
                    .checked_sub(usage.records_verified)
                    .ok_or_else(|| invalid("snapshot history record bound exceeded"))?,
                max_bytes: history_budget
                    .max_bytes
                    .checked_sub(usage.bytes_read)
                    .ok_or_else(|| invalid("snapshot history byte bound exceeded"))?,
            };
            for delta in &publication.batch.deltas {
                check_authority(cx, tree)?;
                let Some(root_id) = delta.object_id.as_str().strip_prefix("obj:footage:") else {
                    continue;
                };
                if !root_id.starts_with("gop:")
                    || delta.family != FAMILY_FOOTAGE_IMPORT
                    || delta.plane != Plane::Authority
                    || delta.witness_digest != Some(projected.import_id)
                    || delta.validity != projected.capture_interval
                    || publication.current_revisions.get(&delta.object_id)
                        != Some(&ObjectRevision::from(delta))
                {
                    continue;
                }
                if !_retention.is_available(projected.import_id)
                    || !_retention.is_available(delta.payload_digest)
                    || self.pack_store.object_tombstone(&projected.import_id)?.is_some()
                    || self.pack_store.object_tombstone(&delta.payload_digest)?.is_some()
                {
                    return Err(invalid("snapshot source closure is denied by deletion authority"));
                }
                let observed = self.pack_store.inspect_live_root(root_id, |root| {
                    if root.generation != delta.new_generation {
                        return Err(invalid(
                            "snapshot GOP catalog generation differs from canonical import",
                        ));
                    }
                    let source = self.read_snapshot_root(
                        root,
                        delta.payload_digest,
                        &projected,
                        frame,
                        pack_budget,
                        cx,
                        tree,
                    )?;
                    // Observe the pinned anchor before releasing the live-root fence.
                    check_authority(cx, tree)?;
                    if source.is_some() && self.projection.try_snapshot_latest()?.anchor() != anchor
                    {
                        return Err(invalid("snapshot authority changed during readback"));
                    }
                    Ok::<_, DaemonError>(source)
                })?;
                if let Some(Some(source)) = observed {
                    // A current source proof is anchored at the verified read cut. Do not
                    // recapture a later head when the control journal records the outcome.
                    return Ok(Some(SnapshotSourceObservation { source, anchor }));
                }
            }
        }
        if truncated {
            return Err(invalid("snapshot source query exceeds its import bound"));
        }
        Ok(None)
    }

    #[allow(clippy::too_many_arguments)]
    fn read_snapshot_root(
        &self,
        root: &VirtualRootRecord,
        metadata_digest: ContentDigest,
        projected: &ProjectedFootageImport,
        frame: &CameraFrame,
        budget: &PackReadBudget,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<Option<SnapshotSourceReceipt>, DaemonError> {
        check_authority(cx, tree)?;
        if fss_reference::retained_source::native::native_gop_ordinal(
            &root.root_id,
            &frame.sensor_id,
            frame.stream_generation,
        )
        .is_none()
            || !matches!(root.kind.as_str(), "media-gop-v1" | "media-gop-v2")
            || root.root_digest != projected.import_id
            || root.metadata_digest != Some(metadata_digest)
            || root.child_count != projected.capsule_count
            || root.created_at_ns != projected.capture_interval.latest
        {
            return Err(invalid(
                "snapshot GOP catalog identity differs from canonical import",
            ));
        }
        let location = self
            .pack_store
            .lookup(&metadata_digest)?
            .ok_or_else(|| invalid("snapshot import metadata is unavailable"))?;
        if location.object_kind != PACK_KIND_METADATA || location.len > MAX_SNAPSHOT_METADATA_BYTES
        {
            return Err(invalid(
                "snapshot import metadata exceeds its bound or kind",
            ));
        }
        let metadata = self
            .pack_store
            .read_verified_with_budget(&metadata_digest, budget)?;
        let ProjectionRecordPayload::FootageImport(import) =
            ProjectionRecordPayload::decode_bytes(&metadata)?
        else {
            return Err(invalid(
                "snapshot canonical payload is not a footage import",
            ));
        };
        if import != payload_for(projected)
            || import.import_id != import.manifest_digest
            || import.total_bytes.checked_add(metadata.len() as u64)
                != Some(root.total_payload_bytes)
            || self
                .pack_store
                .lookup(&import.import_id)?
                .is_none_or(|location| {
                    location.object_kind != PACK_KIND_MEDIA_CHUNK
                        || location.len != import.total_bytes
                })
        {
            return Err(invalid(
                "snapshot metadata does not match the visible import",
            ));
        }
        check_authority(cx, tree)?;
        let source = self
            .pack_store
            .read_verified_with_budget(&import.import_id, budget)?;
        let media = MediaChunkView::parse(&source)?;
        if media.codec() != frame.codec
            || media.clock_basis() != ClockBasis::HostMonotonic
            || media.stream_id() != frame.stream_id.as_str()
            || media.frame_count() as u64 != import.capsule_count
            || media.window_start_ns() != import.capture_interval.earliest
            || media.window_end_ns() != import.capture_interval.latest
            || source.len() as u64 != import.total_bytes
        {
            return Err(invalid(
                "snapshot source chunk differs from its canonical descriptor",
            ));
        }
        let mut selected = None;
        let mut previous = None;
        for index in 0..media.frame_count() {
            check_authority(cx, tree)?;
            let entry = media.frame_entry(index)?;
            if entry.sequence == 0
                || entry.timestamp_ns < media.window_start_ns()
                || entry.timestamp_ns > media.window_end_ns()
                || previous.is_some_and(|(sequence, time)| {
                    entry.sequence <= sequence || entry.timestamp_ns < time
                })
            {
                return Err(invalid("snapshot source sequence or time is ambiguous"));
            }
            previous = Some((entry.sequence, entry.timestamp_ns));
            if entry.sequence != frame.sequence {
                continue;
            }
            let expected_flags = if frame.is_keyframe {
                MEDIA_FRAME_FLAG_KEYFRAME
            } else {
                0
            } | if frame.discontinuity_before {
                MEDIA_FRAME_FLAG_DISCONTINUITY
            } else {
                0
            };
            if entry.timestamp_ns.0 != frame.host_receive_ns
                || entry.digest != frame.source_digest
                || entry.payload_len as usize != frame.encoded_payload.len()
                || entry.flags != expected_flags
                || media.frame_bytes_verified(index)? != frame.encoded_payload.as_slice()
            {
                return Err(invalid(
                    "snapshot requested frame differs from retained source",
                ));
            }
            selected = Some(SnapshotSourceReceipt {
                root_id: root.root_id.clone(),
                media_chunk_digest: import.import_id,
                import_metadata_digest: metadata_digest,
                frame_index: u32::try_from(index)
                    .map_err(|_| invalid("snapshot source frame index exceeds its bound"))?,
                sensor_id: frame.sensor_id.clone(),
                stream_id: frame.stream_id.clone(),
                stream_generation: frame.stream_generation,
                sequence: frame.sequence,
                host_receive_ns: frame.host_receive_ns,
                source_digest: frame.source_digest,
                source_bytes: frame.encoded_payload.len() as u64,
                import_commit_sequence: projected.committed_sequence,
            });
        }
        if let Some(receipt) = &selected {
            receipt.validate()?;
        }
        check_authority(cx, tree)?;
        Ok(selected)
    }
}

fn payload_for(projected: &ProjectedFootageImport) -> FootageImportPayload {
    FootageImportPayload {
        import_id: projected.import_id,
        adapter_kind: projected.adapter_kind,
        sensor_id: projected.sensor_id.clone(),
        stream_id: projected.stream_id.clone(),
        capture_interval: projected.capture_interval,
        manifest_digest: projected.manifest_digest,
        capsule_count: projected.capsule_count,
        total_bytes: projected.total_bytes,
        adapter_id: projected.adapter_id.clone(),
        adapter_generation: projected.adapter_generation.clone(),
        completed: projected.completed,
    }
}

fn check_authority(cx: &AuthorityCx, tree: &RegionTree) -> Result<(), DaemonError> {
    if cx.is_cancel_requested(tree)? {
        return Err(CombinerError::Cancelled.into());
    }
    Ok(())
}

fn invalid(detail: &'static str) -> DaemonError {
    CombinerError::InvalidProposal(detail).into()
}
