#![forbid(unsafe_code)]
//! Pure canonical projection replay owns import visibility, privacy and deletion aliases.
//! In particular, a named deletion preserves object aliases; deleting an old alias can
//! retract a later same-content reimport. The ordinary projection reducer defines this.

use std::collections::BTreeMap;

use fss_core::{ContentDigest, EvidenceDelta, ObjectId, ObjectRevision, Plane, SensorId, StreamId};
use fss_object::ObjectManifest;
use fss_pack::VirtualRootRecord;
use fss_projection_store::{
    FAMILY_ALERT_EFFECT_OUTCOME, FAMILY_EFFECT_OUTCOME, FAMILY_EVENT_REVISION,
    FAMILY_FOOTAGE_IMPORT, FAMILY_PRIVACY_MASK_POLICY, FootageAdapterKind, FootageImportPayload,
    HistoryChainMode, InMemoryPayloadResolver, ProjectedFootageImport, ProjectionRecordPayload,
    ProjectionSnapshot, is_projected_family, replay_from_batches,
};

use super::{ImmutableRetainedSource, MAX_NATIVE_METADATA_BYTES, RetainedSource, corrupt};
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
    event_declarations: BTreeMap<(u64, ContentDigest), EvidenceDelta>,
    first_privacy_declarations: BTreeMap<SensorId, u64>,
    imports: BTreeMap<ContentDigest, ImportDeclaration>,
    native_order: BTreeMap<NativeSourceIdentity, NativeSourceOrder>,
}

#[derive(Clone)]
struct ImportDeclaration {
    delta: EvidenceDelta,
    import: FootageImportPayload,
    metadata_bytes: usize,
    commit_sequence: u64,
}

/// The root name contains a lossy sensor spelling, so it is never a source identity.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct NativeSourceIdentity {
    sensor_id: SensorId,
    stream_id: StreamId,
    adapter_kind: FootageAdapterKind,
    adapter_id: String,
    adapter_generation: String,
}

#[derive(Default)]
struct NativeSourceOrder {
    // An unavailable ordinal remains a barrier; absence must not select older footage.
    ordinals: BTreeMap<u64, Option<ContentDigest>>,
    malformed: bool,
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
    let mut event_declarations = BTreeMap::new();
    let mut first_privacy_declarations = BTreeMap::new();
    let mut declarations: BTreeMap<ContentDigest, Vec<ImportDeclaration>> = BTreeMap::new();
    // The snapshot has already verified the complete reference-deletion transcript. Enroll
    // its exact metadata in native final revalidation too, including header-only denials
    // whose plans do not yet appear as projected tombstone transitions.
    for entry in owner.snapshot().deletions.entries() {
        for digest in std::iter::once(entry.plan_digest).chain(entry.completion_digest) {
            owner.read_native_metadata(
                digest,
                owner
                    .limits
                    .snapshot
                    .max_object_bytes
                    .min(crate::deletion::MAX_DELETION_RECORD_BYTES),
            )?;
        }
    }
    for batch in batches {
        for delta in &batch.deltas {
            owner.admit()?;
            latest.insert(delta.object_id.clone(), ObjectRevision::from(delta));
            if delta.family == FAMILY_EVENT_REVISION {
                // Include every namespace and plane. A later invalid alias cannot inherit
                // an earlier native declaration with the same immutable payload.
                event_declarations.insert(
                    (batch.new_anchor.commit_sequence, delta.payload_digest),
                    delta.clone(),
                );
            }
            if !is_projected_family(&delta.family) {
                continue;
            }
            // Canonical FSPP metadata is permanent replay input even after source retention
            // expires. No source chunks are scanned to reconstruct projection visibility.
            let reference_tombstone = owner
                .snapshot()
                .deletions
                .native_projection_tombstone(delta)
                .is_some();
            let migrated = owner
                .history
                .verified_migration_basis()
                .is_some_and(|basis| basis.admits_delta(delta));
            let maximum = if reference_tombstone {
                owner
                    .limits
                    .snapshot
                    .max_object_bytes
                    .min(crate::deletion::MAX_DELETION_RECORD_BYTES)
            } else if migrated {
                owner.limits.snapshot.max_object_bytes
            } else {
                MAX_NATIVE_METADATA_BYTES
            };
            // A completed historical deletion can remove an old source root while retaining
            // its exact event witness. Never probe deleted source bytes to rebuild a view.
            if migrated
                && owner
                    .snapshot()
                    .deletions
                    .object(delta.payload_digest)
                    .is_some()
            {
                if delta.family == FAMILY_EVENT_REVISION
                    && let Some(witness) = delta.witness_digest
                {
                    let bytes = owner.read_migrated_projection_metadata(witness, maximum)?;
                    retain_migrated_manifest_metadata(owner, delta, &bytes, maximum, &resolver)?;
                    resolver
                        .insert(bytes)
                        .map_err(|_| corrupt("migrated event witness cannot be retained"))?;
                }
                continue;
            }
            let bytes = owner.read_native_metadata(delta.payload_digest, maximum)?;
            if migrated {
                retain_migrated_manifest_metadata(owner, delta, &bytes, maximum, &resolver)?;
            }
            if delta.family == FAMILY_PRIVACY_MASK_POLICY
                && let Ok(ProjectionRecordPayload::PrivacyMask(policy)) =
                    ProjectionRecordPayload::decode_bytes(&bytes)
            {
                // No normal removal operation grants an unmask. Keep the first policy
                // declaration even if a later deletion retracts the current projection.
                first_privacy_declarations
                    .entry(policy.sensor_id)
                    .or_insert(batch.new_anchor.commit_sequence);
            } else if migrated && delta.family == FAMILY_PRIVACY_MASK_POLICY {
                let policy = PrivacyMaskPolicy::from_bytes(&bytes, delta.payload_digest)?;
                first_privacy_declarations
                    .entry(policy.sensor_id().clone())
                    .or_insert(batch.new_anchor.commit_sequence);
            }
            // Index all FSPP footage declarations, including other object namespaces and
            // planes. They can replace or retract a native import in the ordinary reducer.
            if let Ok(ProjectionRecordPayload::FootageImport(import)) =
                ProjectionRecordPayload::decode_bytes(&bytes)
            {
                declarations
                    .entry(import.import_id)
                    .or_default()
                    .push(ImportDeclaration {
                        delta: delta.clone(),
                        import,
                        metadata_bytes: bytes.len(),
                        commit_sequence: batch.new_anchor.commit_sequence,
                    });
            }
            resolver
                .insert(bytes)
                .map_err(|_| corrupt("native projection metadata cannot be retained"))?;
        }
    }
    owner.admit()?;
    let migration_bridge = crate::migration::VerifiedMigrationPayloadResolver::new(
        &resolver,
        owner.history.verified_migration_basis(),
        owner.snapshot().deletions.deleted_objects(),
    );
    let deletion_bridge = crate::deletion::ReferenceDeletionPayloadResolver::from_index(
        &migration_bridge,
        &owner.snapshot().deletions,
    );
    let projection = replay_from_batches(
        genesis,
        HistoryChainMode::V2MerkleEpoch,
        batches,
        &deletion_bridge,
    )
    .map_err(|_| corrupt("native canonical projection replay refused"))?;
    owner.admit()?;
    if projection.anchor.commit_sequence != owner.current_anchor().commit_sequence
        || projection.anchor.authority_root != owner.current_anchor().state_root
    {
        return Err(corrupt("native projection differs from the pinned authority").into());
    }
    let mut imports = BTreeMap::new();
    for (identity, candidates) in &declarations {
        owner.admit()?;
        let Some(projected) = projection.get_footage_import(identity) else {
            continue;
        };
        if let Some(declaration) = select_current_declaration(candidates, projected, &latest) {
            imports.insert(*identity, declaration.clone());
        }
    }
    let mut native_order = BTreeMap::<NativeSourceIdentity, NativeSourceOrder>::new();
    for candidates in declarations.values() {
        for declaration in candidates {
            owner.admit()?;
            if !declaration
                .delta
                .object_id
                .as_str()
                .starts_with("obj:footage:gop:")
            {
                continue;
            }
            let identity = NativeSourceIdentity::from(&declaration.import);
            let order = native_order.entry(identity).or_default();
            order.observe(declaration, imports.get(&declaration.import.import_id));
        }
    }
    Ok(CurrentProjection {
        snapshot: projection,
        resolver,
        latest,
        event_declarations,
        first_privacy_declarations,
        imports,
        native_order,
    })
}

/// Only event/effect metadata is followed, through the original hash-verified manifest.
/// Media children and arbitrary nearby pack records never enter the replay resolver.
fn retain_migrated_manifest_metadata(
    owner: &ImmutableRetainedSource<'_>,
    delta: &EvidenceDelta,
    raw: &[u8],
    maximum: usize,
    resolver: &InMemoryPayloadResolver,
) -> Result<(), RecordedDecodeError> {
    if !matches!(
        delta.family.as_str(),
        FAMILY_EVENT_REVISION | FAMILY_ALERT_EFFECT_OUTCOME | FAMILY_EFFECT_OUTCOME
    ) {
        return Ok(());
    }
    let Ok(manifest) = ObjectManifest::from_canonical_bytes(raw) else {
        return Ok(());
    };
    let metadata = manifest.metadata_digest().or_else(|| {
        (delta.family == FAMILY_EVENT_REVISION)
            .then(|| manifest.children().first().copied())
            .flatten()
    });
    if let Some(digest) = metadata {
        let bytes = owner.read_migrated_projection_metadata(digest, maximum)?;
        resolver
            .insert(bytes)
            .map_err(|_| corrupt("migrated manifest metadata cannot be retained"))?;
    }
    Ok(())
}

pub(super) fn current_import_from_projection(
    owner: &ImmutableRetainedSource<'_>,
    target: ContentDigest,
    authority: &CurrentProjection,
) -> Result<CurrentImport, RecordedDecodeError> {
    owner.admit()?;
    let projected = authority
        .snapshot
        .get_footage_import(&target)
        .ok_or_else(|| corrupt("native import is deleted or absent from current projection"))?;
    let current = authority
        .imports
        .get(&target)
        .ok_or_else(|| corrupt("native import has no exact current canonical declaration"))?;
    let expected = current.import.clone();
    let delta = current.delta.clone();
    let metadata_bytes = current.metadata_bytes;
    let mask = current_mask_from_projection(owner, &expected.sensor_id, authority)?;
    Ok(CurrentImport {
        delta,
        import: expected,
        metadata_bytes,
        commit_sequence: projected.committed_sequence,
        mask,
    })
}

/// Native FSPP privacy authority; this does not use the legacy file mask namespace.
pub(super) fn current_mask_from_projection(
    owner: &ImmutableRetainedSource<'_>,
    sensor: &SensorId,
    authority: &CurrentProjection,
) -> Result<MaskBinding, RecordedDecodeError> {
    owner.admit()?;
    match authority.snapshot.get_privacy_mask(sensor) {
        None => Ok(MaskBinding::NoPolicy),
        Some(current) => {
            let bytes =
                owner.read_native_metadata(current.policy_digest, MAX_NATIVE_METADATA_BYTES)?;
            let policy = PrivacyMaskPolicy::from_bytes(&bytes, current.policy_digest)?;
            if &current.sensor_id != sensor
                || policy.sensor_id() != sensor
                || current.generation == 0
            {
                return Err(PrivacyMaskError::InvalidRecord.into());
            }
            Ok(MaskBinding::Policy(Box::new(RetainedMaskPolicy {
                policy,
                digest: current.policy_digest,
                generation: current.generation,
            })))
        }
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

/// Match the complete projected payload before checking the selected object's revision.
/// In particular, an invalid later alias must never fall back to an earlier native alias.
fn select_current_declaration<'a>(
    candidates: &'a [ImportDeclaration],
    projected: &ProjectedFootageImport,
    latest: &BTreeMap<ObjectId, ObjectRevision>,
) -> Option<&'a ImportDeclaration> {
    let expected = payload_for(projected);
    let selected = candidates.iter().rev().find(|candidate| {
        candidate.commit_sequence == projected.committed_sequence
            && candidate.delta.family == FAMILY_FOOTAGE_IMPORT
            && candidate.delta.plane == Plane::Authority
            && candidate.import == expected
    })?;
    (latest.get(&selected.delta.object_id) == Some(&ObjectRevision::from(&selected.delta)))
        .then_some(selected)
}

impl From<&FootageImportPayload> for NativeSourceIdentity {
    fn from(import: &FootageImportPayload) -> Self {
        Self {
            sensor_id: import.sensor_id.clone(),
            stream_id: import.stream_id.clone(),
            adapter_kind: import.adapter_kind,
            adapter_id: import.adapter_id.clone(),
            adapter_generation: import.adapter_generation.clone(),
        }
    }
}

/// Parse only the exact daemon spelling, without allowing numeric/lexical aliases.
fn native_ordinal(import: &FootageImportPayload, object: &ObjectId) -> Option<u64> {
    let generation_text = import.adapter_generation.strip_prefix("gen:")?;
    let generation = generation_text
        .parse::<u64>()
        .ok()
        .filter(|value| *value > 0)?;
    if generation_text != generation.to_string() {
        return None;
    }
    super::native_gop_ordinal(
        object.as_str().strip_prefix("obj:footage:")?,
        &import.sensor_id,
        generation,
    )
}

/// Bind native stream generation and sensor naming to the committed footage row.
pub(crate) fn matches_native_import(delta: &EvidenceDelta, import: &FootageImportPayload) -> bool {
    delta.family == FAMILY_FOOTAGE_IMPORT
        && delta.plane == Plane::Authority
        && import.completed
        && import.capsule_count > 0
        && import.total_bytes > 0
        && import.manifest_digest == import.import_id
        && delta.witness_digest == Some(import.import_id)
        && delta.validity == import.capture_interval
        && native_ordinal(import, &delta.object_id).is_some()
}

fn admissible_native_declaration(declaration: &ImportDeclaration) -> bool {
    matches_native_import(&declaration.delta, &declaration.import)
}

impl NativeSourceOrder {
    fn observe(&mut self, declaration: &ImportDeclaration, current: Option<&ImportDeclaration>) {
        let Some(ordinal) = native_ordinal(&declaration.import, &declaration.delta.object_id)
        else {
            self.malformed = true;
            return;
        };
        let identity = current
            .filter(|current| {
                current.delta.object_id == declaration.delta.object_id
                    && NativeSourceIdentity::from(&current.import)
                        == NativeSourceIdentity::from(&declaration.import)
                    && admissible_native_declaration(current)
            })
            .map(|current| current.import.import_id);
        self.ordinals
            .entry(ordinal)
            .and_modify(|existing| {
                if *existing != identity {
                    *existing = None;
                }
            })
            .or_insert(identity);
    }

    fn predecessor(
        &self,
        ordinal: u64,
        identity: ContentDigest,
    ) -> Result<Option<ContentDigest>, RecordedDecodeError> {
        if self.malformed || self.ordinals.get(&ordinal) != Some(&Some(identity)) {
            return Err(corrupt("native prediction source ordering is ambiguous").into());
        }
        match self.ordinals.range(..ordinal).next_back() {
            None => Ok(None),
            Some((_, Some(identity))) => Ok(Some(*identity)),
            Some((_, None)) => Err(corrupt("native prediction predecessor is not current").into()),
        }
    }
}

fn privacy_was_declared(
    declarations: &BTreeMap<SensorId, u64>,
    sensor: &SensorId,
    at_or_before: u64,
) -> bool {
    declarations
        .get(sensor)
        .is_some_and(|first| *first <= at_or_before)
}

impl CurrentProjection {
    /// A removed/deleted policy cannot silently turn a formerly masked producer into
    /// NoPolicy. This history index is metadata-only and is built during the existing pass.
    pub(super) fn privacy_declared_at_or_before(
        &self,
        sensor: &SensorId,
        at_or_before: u64,
    ) -> bool {
        privacy_was_declared(&self.first_privacy_declarations, sensor, at_or_before)
    }

    pub(super) fn event_declaration(
        &self,
        commit_sequence: u64,
        payload: ContentDigest,
    ) -> Option<&EvidenceDelta> {
        self.event_declarations.get(&(commit_sequence, payload))
    }

    /// Finds the immediately preceding canonical publication for this exact source.
    /// Discovery is metadata-only and shares the complete pinned projection. The caller
    /// must still admit its catalog/source closure, event hold, codec and frame continuity.
    pub(super) fn native_predecessor_identity(
        &self,
        current_root: &VirtualRootRecord,
        current_import: &FootageImportPayload,
    ) -> Result<Option<ContentDigest>, RecordedDecodeError> {
        let current = self
            .imports
            .get(&current_import.import_id)
            .ok_or_else(|| corrupt("native prediction source has no current declaration"))?;
        if current.import != *current_import
            || !admissible_native_declaration(current)
            || current
                .delta
                .object_id
                .as_str()
                .strip_prefix("obj:footage:")
                != Some(current_root.root_id.as_str())
            || current_root.root_digest != current_import.import_id
            || current_root.metadata_digest != Some(current.delta.payload_digest)
            || current_root.generation != current.delta.new_generation
            || current_root.child_count != current_import.capsule_count
            || current_root.created_at_ns != current_import.capture_interval.latest
            || current_import
                .total_bytes
                .checked_add(current.metadata_bytes as u64)
                != Some(current_root.total_payload_bytes)
            || !matches!(current_root.kind.as_str(), "media-gop-v1" | "media-gop-v2")
        {
            return Err(
                corrupt("native prediction source differs from the current declaration").into(),
            );
        }
        let ordinal = native_ordinal(current_import, &current.delta.object_id)
            .ok_or_else(|| corrupt("native prediction source has invalid publication ordering"))?;
        self.native_order
            .get(&NativeSourceIdentity::from(current_import))
            .ok_or_else(|| corrupt("native prediction source ordering is unavailable"))?
            .predecessor(ordinal, current_import.import_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fss_core::{CaptureInterval, TimestampNs};

    type Test = Result<(), Box<dyn std::error::Error>>;

    fn declaration(
        ordinal: u64,
        marker: &[u8],
    ) -> Result<ImportDeclaration, Box<dyn std::error::Error>> {
        let identity = ContentDigest::sha256(marker);
        let interval = CaptureInterval::point(TimestampNs(i128::from(ordinal)));
        let import = FootageImportPayload {
            import_id: identity,
            adapter_kind: FootageAdapterKind::Rtsp,
            sensor_id: SensorId::parse("sensor:camera")?,
            stream_id: StreamId::parse("stream:camera")?,
            capture_interval: interval,
            manifest_digest: identity,
            capsule_count: 1,
            total_bytes: 123,
            adapter_id: "adapter:rtsp".to_owned(),
            adapter_generation: "gen:7".to_owned(),
            completed: true,
        };
        let metadata = ProjectionRecordPayload::FootageImport(import.clone()).encode_bytes()?;
        Ok(ImportDeclaration {
            delta: EvidenceDelta {
                delta_id: format!("delta:footage:{ordinal}"),
                family: FAMILY_FOOTAGE_IMPORT.to_owned(),
                object_id: ObjectId::parse(format!("obj:footage:gop:sensor_camera:7:{ordinal}"))?,
                prior_generation: None,
                new_generation: 1,
                validity: interval,
                plane: Plane::Authority,
                payload_digest: ContentDigest::sha256(&metadata),
                witness_digest: Some(identity),
                operation_id: None,
            },
            import,
            metadata_bytes: metadata.len(),
            commit_sequence: 9,
        })
    }

    fn projected(declaration: &ImportDeclaration) -> ProjectedFootageImport {
        let import = &declaration.import;
        ProjectedFootageImport {
            import_id: import.import_id,
            adapter_kind: import.adapter_kind,
            sensor_id: import.sensor_id.clone(),
            stream_id: import.stream_id.clone(),
            capture_interval: import.capture_interval,
            manifest_digest: import.manifest_digest,
            capsule_count: import.capsule_count,
            total_bytes: import.total_bytes,
            adapter_id: import.adapter_id.clone(),
            adapter_generation: import.adapter_generation.clone(),
            completed: import.completed,
            committed_sequence: declaration.commit_sequence,
        }
    }

    #[test]
    fn current_declaration_preserves_last_match_and_invalid_alias_refusal() -> Test {
        let native = declaration(2, b"native")?;
        let mut alias = native.clone();
        alias.delta.object_id = ObjectId::parse("obj:file:same-content-alias")?;
        let mut other = native.clone();
        other.delta.object_id = ObjectId::parse("obj:file:different-payload")?;
        other.import.adapter_id = "adapter:other".to_owned();
        let expected = projected(&native);
        let candidates = vec![native.clone(), alias.clone(), other.clone()];
        let mut latest = BTreeMap::from([
            (
                native.delta.object_id.clone(),
                ObjectRevision::from(&native.delta),
            ),
            (
                alias.delta.object_id.clone(),
                ObjectRevision::from(&alias.delta),
            ),
            (
                other.delta.object_id.clone(),
                ObjectRevision::from(&other.delta),
            ),
        ]);
        assert_eq!(
            select_current_declaration(&candidates, &expected, &latest)
                .map(|current| &current.delta.object_id),
            Some(&alias.delta.object_id),
            "last exact declaration must include a later nonnative alias"
        );
        let mut changed = ObjectRevision::from(&alias.delta);
        changed.generation += 1;
        latest.insert(alias.delta.object_id.clone(), changed);
        assert!(
            select_current_declaration(&candidates, &expected, &latest).is_none(),
            "a stale final alias must not fall back to the earlier native declaration"
        );
        Ok(())
    }

    #[test]
    fn native_predecessors_follow_numeric_publication_order() -> Test {
        let first = declaration(2, b"first")?;
        let previous = declaration(10, b"previous")?;
        let target = declaration(11, b"target")?;
        let mut order = NativeSourceOrder::default();
        for item in [&target, &first, &previous] {
            order.observe(item, Some(item));
        }
        assert_eq!(
            order.predecessor(11, target.import.import_id)?,
            Some(previous.import.import_id)
        );
        assert_eq!(
            order.predecessor(10, previous.import.import_id)?,
            Some(first.import.import_id)
        );
        assert_eq!(order.predecessor(2, first.import.import_id)?, None);
        Ok(())
    }

    #[test]
    fn deleted_and_retargeted_predecessors_are_refusal_barriers() -> Test {
        let old = declaration(2, b"old")?;
        let removed = declaration(10, b"removed")?;
        let target = declaration(11, b"target")?;
        let mut alias = removed.clone();
        alias.delta.object_id = ObjectId::parse("obj:file:retargeted-import")?;
        for current in [None, Some(&alias)] {
            let mut order = NativeSourceOrder::default();
            order.observe(&old, Some(&old));
            order.observe(&removed, current);
            order.observe(&target, Some(&target));
            assert!(
                order.predecessor(11, target.import.import_id).is_err(),
                "unavailable nearest footage cannot select an older surviving source"
            );
        }
        Ok(())
    }

    #[test]
    fn source_identity_keeps_sensor_stream_adapter_and_generation_distinct() -> Test {
        let original = declaration(2, b"original")?;
        let key = NativeSourceIdentity::from(&original.import);
        for field in 0..5 {
            let mut other = original.import.clone();
            match field {
                0 => other.sensor_id = SensorId::parse("sensor_camera")?,
                1 => other.stream_id = StreamId::parse("stream:other")?,
                2 => other.adapter_kind = FootageAdapterKind::File,
                3 => other.adapter_id = "adapter:synthetic".to_owned(),
                _ => other.adapter_generation = "gen:8".to_owned(),
            }
            assert_ne!(NativeSourceIdentity::from(&other), key);
            if field == 0 {
                assert_eq!(
                    native_ordinal(&other, &original.delta.object_id),
                    Some(2),
                    "sensor spelling collision is deliberately present in this fixture"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn malformed_or_ambiguous_ordinals_never_choose_a_predecessor() -> Test {
        let previous = declaration(10, b"previous")?;
        let target = declaration(11, b"target")?;
        for suffix in ["010", "0", "18446744073709551616", "ten"] {
            let mut malformed = previous.clone();
            malformed.delta.object_id =
                ObjectId::parse(format!("obj:footage:gop:sensor_camera:7:{suffix}"))?;
            let mut order = NativeSourceOrder::default();
            order.observe(&malformed, Some(&malformed));
            order.observe(&target, Some(&target));
            assert!(order.predecessor(11, target.import.import_id).is_err());
        }
        let replacement = declaration(10, b"replacement")?;
        let mut order = NativeSourceOrder::default();
        order.observe(&previous, Some(&previous));
        order.observe(&replacement, Some(&replacement));
        order.observe(&target, Some(&target));
        assert!(
            order.predecessor(11, target.import.import_id).is_err(),
            "one ordinal cannot choose between distinct source identities by digest order"
        );
        Ok(())
    }

    #[test]
    fn declaration_without_exact_source_witness_is_not_admissible() -> Test {
        let mut previous = declaration(10, b"previous")?;
        let target = declaration(11, b"target")?;
        previous.delta.witness_digest = Some(ContentDigest::sha256(b"other"));
        let mut order = NativeSourceOrder::default();
        order.observe(&previous, Some(&previous));
        order.observe(&target, Some(&target));
        assert!(order.predecessor(11, target.import.import_id).is_err());
        Ok(())
    }
    #[test]
    fn native_no_policy_cannot_hide_a_producer_time_mask_declaration() -> Test {
        let sensor = SensorId::parse("sensor:masked")?;
        let unrelated = SensorId::parse("sensor:other")?;
        let declarations = BTreeMap::from([(sensor.clone(), 7_u64)]);
        assert!(!privacy_was_declared(&declarations, &sensor, 6));
        assert!(privacy_was_declared(&declarations, &sensor, 7));
        assert!(privacy_was_declared(&declarations, &sensor, 99));
        assert!(!privacy_was_declared(&declarations, &unrelated, 99));
        // The index survives current projection removal: deletion does not grant
        // permission to reinterpret original privacy wrappers as bare model hashes.
        let current_binding = MaskBinding::NoPolicy;
        assert!(
            matches!(current_binding, MaskBinding::NoPolicy)
                && privacy_was_declared(&declarations, &sensor, 99)
        );
        Ok(())
    }
}
