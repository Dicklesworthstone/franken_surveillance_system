#![forbid(unsafe_code)]
//! Pure canonical projection replay owns import visibility, privacy and deletion aliases.
//! In particular, a named deletion preserves object aliases; deleting an old alias can
//! retract a later same-content reimport. The ordinary projection reducer defines this.

use std::collections::BTreeMap;

use fss_core::{ContentDigest, EvidenceDelta, ObjectId, ObjectRevision, Plane};
use fss_projection_store::{
    FAMILY_FOOTAGE_IMPORT, FootageImportPayload, HistoryChainMode, InMemoryPayloadResolver,
    PayloadResolver, ProjectedFootageImport, ProjectionRecordPayload, ProjectionSnapshot,
    is_projected_family, replay_from_batches,
};

use super::{
    ImmutableRetainedSource, MAX_NATIVE_METADATA_BYTES, PACK_KIND_METADATA, RetainedSource,
    corrupt,
};
use crate::ingest::privacy_mask::{
    MaskBinding, PrivacyMaskError, PrivacyMaskPolicy, RetainedMaskPolicy,
};
use crate::ingest::recorded_decode::RecordedDecodeError;

pub(super) struct CurrentImport {
    pub(super) delta: EvidenceDelta,
    pub(super) import: FootageImportPayload,
    pub(super) metadata_bytes: usize,
    pub(super) commit_sequence: u64,
    pub(super) mask: MaskBinding,
}

/// One canonical reducer result shared by every source in an event hydration request.
/// The resolver indexes already charged immutable payloads; it grants no additional reads.
pub(super) struct CurrentProjection {
    pub(super) snapshot: ProjectionSnapshot,
    pub(super) resolver: InMemoryPayloadResolver,
    pub(super) latest: BTreeMap<ObjectId, ObjectRevision>,
}

pub(super) fn current_projection(
    owner: &ImmutableRetainedSource<'_>,
) -> Result<CurrentProjection, RecordedDecodeError> {
    let batches = owner.ledger().batches();
    let genesis = &batches
        .first()
        .ok_or_else(|| corrupt("native import has no canonical history"))?
        .basis_anchor;
    let resolver = InMemoryPayloadResolver::new();
    let mut latest = BTreeMap::new();
    for batch in batches {
        for delta in &batch.deltas {
            owner.admit()?;
            latest.insert(delta.object_id.clone(), ObjectRevision::from(delta));
            if !is_projected_family(&delta.family) {
                continue;
            }
            // Canonical FSPP metadata is permanent replay input even after source retention
            // expires. No source chunks are scanned to reconstruct projection visibility.
            let bytes = owner.read_native_object(
                delta.payload_digest,
                PACK_KIND_METADATA,
                MAX_NATIVE_METADATA_BYTES,
            )?;
            resolver
                .insert(bytes)
                .map_err(|_| corrupt("native projection metadata cannot be retained"))?;
        }
    }
    owner.admit()?;
    let projection = replay_from_batches(
        genesis,
        HistoryChainMode::V2MerkleEpoch,
        batches,
        &resolver,
    )
    .map_err(|_| corrupt("native canonical projection replay refused"))?;
    owner.admit()?;
    if projection.anchor.commit_sequence != owner.current_anchor().commit_sequence
        || projection.anchor.authority_root != owner.current_anchor().state_root
    {
        return Err(corrupt("native projection differs from the pinned authority").into());
    }
    Ok(CurrentProjection {
        snapshot: projection,
        resolver,
        latest,
    })
}

pub(super) fn current_import(
    owner: &ImmutableRetainedSource<'_>,
    target: ContentDigest,
) -> Result<CurrentImport, RecordedDecodeError> {
    let projection = current_projection(owner)?;
    current_import_from_projection(owner, target, &projection)
}

pub(super) fn current_import_from_projection(
    owner: &ImmutableRetainedSource<'_>,
    target: ContentDigest,
    authority: &CurrentProjection,
) -> Result<CurrentImport, RecordedDecodeError> {
    owner.admit()?;
    let projected = authority.snapshot
        .get_footage_import(&target)
        .ok_or_else(|| corrupt("native import is deleted or absent from current projection"))?;
    let expected = payload_for(projected);
    let mut selected = None;
    for batch in owner.ledger().batches() {
        if batch.new_anchor.commit_sequence != projected.committed_sequence {
            continue;
        }
        for delta in &batch.deltas {
            if delta.family != FAMILY_FOOTAGE_IMPORT || delta.plane != Plane::Authority {
                continue;
            }
            let bytes = authority.resolver
                .resolve(&delta.payload_digest)
                .map_err(|_| corrupt("native current import metadata unavailable"))?
                .ok_or_else(|| corrupt("native current import metadata unavailable"))?;
            if ProjectionRecordPayload::decode_bytes(&bytes)
                .is_ok_and(|payload| payload == ProjectionRecordPayload::FootageImport(expected.clone()))
            {
                // ProjectionTables applies deltas in this exact canonical order.
                selected = Some((delta.clone(), bytes.len()));
            }
        }
    }
    let (delta, metadata_bytes) =
        selected.ok_or_else(|| corrupt("current import has no native canonical declaration"))?;
    if authority.latest.get(&delta.object_id) != Some(&ObjectRevision::from(&delta)) {
        return Err(corrupt("native import is not the current canonical object revision").into());
    }
    let mask = match authority.snapshot.get_privacy_mask(&expected.sensor_id) {
        None => MaskBinding::NoPolicy,
        Some(current) => {
            let bytes = owner.read_native_object(
                current.policy_digest,
                PACK_KIND_METADATA,
                MAX_NATIVE_METADATA_BYTES,
            )?;
            let policy = PrivacyMaskPolicy::from_bytes(&bytes, current.policy_digest)?;
            if policy.sensor_id() != &expected.sensor_id || current.generation == 0 {
                return Err(PrivacyMaskError::InvalidRecord.into());
            }
            MaskBinding::Policy(Box::new(RetainedMaskPolicy {
                policy,
                digest: current.policy_digest,
                generation: current.generation,
            }))
        }
    };
    Ok(CurrentImport {
        delta,
        import: expected,
        metadata_bytes,
        commit_sequence: projected.committed_sequence,
        mask,
    })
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
