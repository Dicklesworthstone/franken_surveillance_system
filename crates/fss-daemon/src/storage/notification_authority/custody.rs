#![forbid(unsafe_code)]
//! Native source bytes and event-owned active retention pins are separate required proofs.

use fss_core::{ClockBasis, Plane};
use fss_pack::{MediaChunkView, PACK_KIND_MEDIA_CHUNK, RootStatus};
use fss_projection_store::{FAMILY_EVIDENCE_HOLD, FAMILY_FOOTAGE_IMPORT};

use super::*;

const MAX_SOURCE_ROOTS: usize = 256;
const MAX_SOURCE_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct SourceFrame {
    pub(super) stream_id: String,
    pub(super) stream_generation: u64,
    pub(super) sequence: u64,
}

pub(super) struct SourceCustody {
    pub(super) roots: BTreeSet<ContentDigest>,
    pub(super) frames: BTreeMap<(SensorId, ContentDigest), SourceFrame>,
}

impl StorageEngine {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn find_standing_single_source(
        &self,
        frame: &CameraFrame,
        witness_digest: ContentDigest,
        privacy: MaskBinding,
        deletions: &ReferenceDeletionAuthority,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<StandingSingleSensorSource, DaemonError> {
        let metadata_budget = PackReadBudget::new(MAX_AUTHORITY_METADATA_BYTES);
        let history = self.standing_source_history(&metadata_budget, deletions)?;
        let current_privacy = self.notification_privacy_bindings(
            std::slice::from_ref(&frame.sensor_id),
            &history,
            &metadata_budget,
            deletions,
            cx,
            tree,
        )?;
        if current_privacy.get(&frame.sensor_id) != Some(&privacy) {
            return Err(invalid(
                "standing single-sensor canonical privacy differs from inference",
            ));
        }
        let source_budget = PackReadBudget::new(MAX_SOURCE_BYTES);
        let prefix = format!(
            "gop:{}:{}:",
            fss_reference::retained_source::native::native_sensor_component(&frame.sensor_id),
            frame.stream_generation,
        );
        let mut matching = 0;
        for (scanned, (root_id, root)) in self
            .candidate_roots
            .range(prefix.clone()..)
            .take_while(|(id, _)| id.starts_with(&prefix))
            .enumerate()
        {
            if scanned >= HISTORY_BUDGET.max_records as usize {
                return Err(invalid(
                    "standing source search exceeds its retained-root bound",
                ));
            }
            if cx.is_cancel_requested(tree)? {
                return Err(fss_projection_store::CombinerError::Cancelled.into());
            }
            let received_at = fss_core::TimestampNs(frame.host_receive_ns);
            if received_at < root.capture_interval.earliest
                || received_at > root.capture_interval.latest
            {
                continue;
            }
            matching += 1;
            if matching > MAX_SOURCE_ROOTS {
                return Err(invalid("standing source search exceeds its GOP bound"));
            }
            let source = StandingSingleSensorSource {
                witness_digest,
                sensor_id: frame.sensor_id.clone(),
                stream_id: frame.stream_id.to_string(),
                stream_generation: frame.stream_generation,
                sequence: frame.sequence,
                received_at,
                source_digest: frame.source_digest,
                root_id: root_id.clone(),
                media_digest: root.media_digest,
                metadata_digest: root.metadata_digest,
                privacy: privacy.clone(),
            };
            if self.standing_source_custody(
                &source,
                &history,
                &metadata_budget,
                &source_budget,
                deletions,
            )? {
                self.require_notification_migration(&metadata_budget)?;
                return Ok(source);
            }
        }
        Err(invalid(
            "standing single-sensor frame has no retained source closure",
        ))
    }

    pub(super) fn require_standing_single_source(
        &self,
        source: &StandingSingleSensorSource,
        deletions: &ReferenceDeletionAuthority,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<(), DaemonError> {
        cx.require_grant_for(RuntimeGrant::ReadMedia, source.sensor_id.as_str())
            .map_err(AuthorityError::Grant)?;
        if cx.is_cancel_requested(tree)? {
            return Err(fss_projection_store::CombinerError::Cancelled.into());
        }
        let metadata_budget = PackReadBudget::new(MAX_AUTHORITY_METADATA_BYTES);
        let history = self.standing_source_history(&metadata_budget, deletions)?;
        let source_budget = PackReadBudget::new(MAX_SOURCE_BYTES);
        if !self.standing_source_custody(
            source,
            &history,
            &metadata_budget,
            &source_budget,
            deletions,
        )? {
            return Err(invalid("standing single-sensor source frame changed"));
        }
        let current_privacy = self.notification_privacy_bindings(
            std::slice::from_ref(&source.sensor_id),
            &history,
            &metadata_budget,
            deletions,
            cx,
            tree,
        )?;
        if current_privacy.get(&source.sensor_id) != Some(&source.privacy) {
            return Err(invalid("standing single-sensor canonical privacy changed"));
        }
        self.require_notification_migration(&metadata_budget)?;
        if self.projection.try_snapshot_latest()?.anchor() != history.anchor {
            return Err(invalid(
                "standing source publication changed during verification",
            ));
        }
        Ok(())
    }

    fn standing_source_history(
        &self,
        metadata_budget: &PackReadBudget,
        deletions: &ReferenceDeletionAuthority,
    ) -> Result<PublishedCanonicalBatchSet, DaemonError> {
        if !deletions.is_verified() {
            return Err(invalid("standing source deletion authority is unavailable"));
        }
        self.require_notification_migration(metadata_budget)?;
        let history = self
            .combiner
            .verified_history(HISTORY_BUDGET)?
            .ok_or_else(|| invalid("standing source has no complete retained canonical history"))?;
        if history.anchor != self.projection.try_snapshot_latest()?.anchor()
            || history.current_revisions.contains_key(&ObjectId::parse(
                fss_reference::deployment_backup::RESTORE_FENCE_OBJECT_ID,
            )?)
        {
            return Err(invalid("standing source publication is stale or restored"));
        }
        Ok(history)
    }

    /// Exact-root reread for retries: no deployment-wide source search is performed here.
    fn standing_source_custody(
        &self,
        source: &StandingSingleSensorSource,
        history: &PublishedCanonicalBatchSet,
        metadata_budget: &PackReadBudget,
        source_budget: &PackReadBudget,
        deletions: &ReferenceDeletionAuthority,
    ) -> Result<bool, DaemonError> {
        for digest in [
            source.witness_digest,
            source.source_digest,
            source.media_digest,
            source.metadata_digest,
        ] {
            if !deletions.is_available(digest)
                || self.pack_store.object_tombstone(&digest)?.is_some()
            {
                return Err(invalid(
                    "standing single-sensor source has deletion authority",
                ));
            }
        }
        let root = self
            .candidate_roots
            .get(&source.root_id)
            .ok_or_else(|| invalid("standing single-sensor root is no longer retained"))?;
        let catalog = self
            .pack_store
            .get_root(&source.root_id)?
            .ok_or_else(|| invalid("standing single-sensor root has no custody record"))?;
        if !matches!(catalog.status, RootStatus::Live)
            || root.media_digest != source.media_digest
            || root.metadata_digest != source.metadata_digest
            || catalog.record.root_digest != source.media_digest
            || catalog.record.metadata_digest != Some(source.metadata_digest)
        {
            return Err(invalid("standing single-sensor root changed or retired"));
        }
        let current = history
            .current_revisions
            .get(&ObjectId::parse(format!("obj:footage:{}", source.root_id))?)
            .ok_or_else(|| invalid("standing single-sensor source import is unavailable"))?;
        if current.family != FAMILY_FOOTAGE_IMPORT
            || current.plane != Plane::Authority
            || current.payload_digest != source.metadata_digest
            || current.validity != root.capture_interval
        {
            return Err(invalid(
                "standing single-sensor source import was superseded",
            ));
        }
        let ProjectionRecordPayload::FootageImport(import) =
            self.notification_payload(source.metadata_digest, metadata_budget)?
        else {
            return Err(invalid(
                "standing single-sensor source import family changed",
            ));
        };
        if !import.completed
            || import.import_id != source.media_digest
            || import.manifest_digest != source.media_digest
            || import.sensor_id != source.sensor_id
            || import.stream_id.as_str() != source.stream_id
            || import.adapter_generation != format!("gen:{}", source.stream_generation)
            || import.capture_interval != root.capture_interval
            || import.capsule_count != catalog.record.child_count
            || import.capture_interval.latest != catalog.record.created_at_ns
            || self
                .projection
                .try_snapshot_latest()?
                .get_footage_import(&source.media_digest)
                .is_none()
        {
            return Err(invalid(
                "standing single-sensor source descriptor differs from custody",
            ));
        }
        let location = self
            .pack_store
            .lookup(&source.media_digest)?
            .ok_or_else(|| invalid("standing single-sensor bytes are unavailable"))?;
        if location.object_kind != PACK_KIND_MEDIA_CHUNK || location.len > MAX_SOURCE_BYTES {
            return Err(invalid(
                "standing single-sensor source exceeds its kind or byte bound",
            ));
        }
        let bytes = self
            .pack_store
            .read_verified_with_budget(&source.media_digest, source_budget)?;
        let media = MediaChunkView::parse(&bytes)?;
        if media.clock_basis() != ClockBasis::HostMonotonic
            || media.stream_id() != source.stream_id
            || media.frame_count() as u64 != import.capsule_count
            || bytes.len() as u64 != import.total_bytes
            || media.window_start_ns() != root.capture_interval.earliest
            || media.window_end_ns() != root.capture_interval.latest
        {
            return Err(invalid("standing single-sensor capture identity changed"));
        }
        for index in 0..media.frame_count() {
            let entry = media.frame_entry(index)?;
            if entry.sequence == source.sequence
                && entry.digest == source.source_digest
                && entry.timestamp_ns == source.received_at
            {
                media.frame_bytes_verified(index)?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn notification_source_custody(
        &self,
        event: &EventHypothesis,
        sensors: &[SensorId],
        event_sequences: &BTreeSet<u64>,
        history: &PublishedCanonicalBatchSet,
        metadata_budget: &PackReadBudget,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<SourceCustody, DaemonError> {
        let mut requested = BTreeSet::new();
        let mut sensor_domains = BTreeMap::new();
        for edge in &event.evidence {
            if !edge.counts_as_support() {
                continue;
            }
            let (Some(identity), Some(source)) = (edge.identity_digest, edge.capsule_digest) else {
                return Err(invalid(
                    "native notification support lacks an exact source frame and sensor identity",
                ));
            };
            let sensor = sensors
                .iter()
                .find(|sensor| ContentDigest::sha256(sensor.as_str().as_bytes()) == identity)
                .ok_or_else(|| {
                    invalid("native notification support names an unbound source sensor")
                })?;
            if let Some(prior) = sensor_domains.insert(sensor.clone(), &edge.failure_domain)
                && prior != &edge.failure_domain
            {
                return Err(invalid(
                    "one native source sensor claims multiple independent failure domains",
                ));
            }
            requested.insert((sensor.clone(), source));
        }
        if sensor_domains.len() != sensors.len() {
            return Err(invalid(
                "native notification sensor list differs from its source-bound support",
            ));
        }
        let mut roots = BTreeSet::new();
        let mut frames = BTreeMap::new();
        let source_budget = PackReadBudget::new(MAX_SOURCE_BYTES);
        let snapshot = self.projection.try_snapshot_latest()?;
        for (root_id, root) in &self.candidate_roots {
            if cx.is_cancel_requested(tree)? {
                return Err(fss_projection_store::CombinerError::Cancelled.into());
            }
            let Some(candidate) = self.candidates.get(root_id) else {
                continue;
            };
            let Some(sensor) = sensors
                .iter()
                .find(|sensor| sensor.as_str() == candidate.sensor_id)
            else {
                continue;
            };
            if root.capture_interval.latest < event.interval.earliest
                || event.interval.latest < root.capture_interval.earliest
            {
                continue;
            }
            if roots.len() >= MAX_SOURCE_ROOTS {
                return Err(invalid(
                    "native notification source closure exceeds its GOP bound",
                ));
            }
            let catalog = self
                .pack_store
                .get_root(root_id)?
                .ok_or_else(|| invalid("native notification source has no retained root"))?;
            if !matches!(catalog.status, RootStatus::Live)
                || catalog.record.root_digest != root.media_digest
                || catalog.record.metadata_digest != Some(root.metadata_digest)
                || self
                    .pack_store
                    .object_tombstone(&root.media_digest)?
                    .is_some()
            {
                return Err(invalid(
                    "native notification source is retired or differs from its custody root",
                ));
            }
            let object_id = ObjectId::parse(format!("obj:footage:{root_id}"))?;
            let current = history.current_revisions.get(&object_id).ok_or_else(|| {
                invalid("native notification source has no canonical current import")
            })?;
            if current.family != FAMILY_FOOTAGE_IMPORT
                || current.plane != Plane::Authority
                || current.payload_digest != root.metadata_digest
                || current.validity != root.capture_interval
            {
                return Err(invalid(
                    "native notification source import is superseded or rebound",
                ));
            }
            let ProjectionRecordPayload::FootageImport(import) =
                self.notification_payload(root.metadata_digest, metadata_budget)?
            else {
                return Err(invalid(
                    "native notification source metadata has a mismatched family",
                ));
            };
            if !import.completed
                || import.import_id != root.media_digest
                || import.manifest_digest != root.media_digest
                || &import.sensor_id != sensor
                || import.capture_interval != root.capture_interval
                || import.capsule_count != catalog.record.child_count
                || import.capture_interval.latest != catalog.record.created_at_ns
                || snapshot.get_footage_import(&root.media_digest).is_none()
            {
                return Err(invalid(
                    "native notification source import differs from its retained closure",
                ));
            }
            let stream_generation = import
                .adapter_generation
                .strip_prefix("gen:")
                .and_then(|value| value.parse::<u64>().ok())
                .filter(|generation| *generation > 0)
                .ok_or_else(|| {
                    invalid("native notification source has no native stream generation")
                })?;
            let location = self
                .pack_store
                .lookup(&root.media_digest)?
                .ok_or_else(|| invalid("native notification source bytes are unavailable"))?;
            if location.object_kind != PACK_KIND_MEDIA_CHUNK || location.len > MAX_SOURCE_BYTES {
                return Err(invalid(
                    "native notification source exceeds its kind or byte bound",
                ));
            }
            let bytes = self
                .pack_store
                .read_verified_with_budget(&root.media_digest, &source_budget)?;
            let media = MediaChunkView::parse(&bytes)?;
            if media.clock_basis() != ClockBasis::HostMonotonic
                || media.stream_id() != import.stream_id.as_str()
                || media.frame_count() as u64 != import.capsule_count
                || bytes.len() as u64 != import.total_bytes
                || media.window_start_ns() != root.capture_interval.earliest
                || media.window_end_ns() != root.capture_interval.latest
            {
                return Err(invalid(
                    "native notification source uses an unproven native capture interval",
                ));
            }
            for index in 0..media.frame_count() {
                let entry = media.frame_entry(index)?;
                let key = (sensor.clone(), entry.digest);
                if !requested.contains(&key)
                    || entry.timestamp_ns < event.interval.earliest
                    || event.interval.latest < entry.timestamp_ns
                {
                    continue;
                }
                let _ = media.frame_bytes_verified(index)?;
                let frame = SourceFrame {
                    stream_id: import.stream_id.to_string(),
                    stream_generation,
                    sequence: entry.sequence,
                };
                if let Some(prior) = frames.insert(key, frame.clone())
                    && prior != frame
                {
                    return Err(invalid(
                        "native notification source frame identity is ambiguous across stream generations",
                    ));
                }
            }
            self.notification_active_pin(
                event,
                root.media_digest,
                event_sequences,
                history,
                metadata_budget,
            )?;
            roots.insert(root.media_digest);
        }
        if roots.is_empty() || requested != frames.keys().cloned().collect() {
            return Err(invalid(
                "native notification source frame custody is incomplete",
            ));
        }
        Ok(SourceCustody { roots, frames })
    }

    fn notification_active_pin(
        &self,
        event: &EventHypothesis,
        target: ContentDigest,
        event_sequences: &BTreeSet<u64>,
        history: &PublishedCanonicalBatchSet,
        budget: &PackReadBudget,
    ) -> Result<(), DaemonError> {
        let key =
            ContentDigest::sha256(format!("{}\0{}", event.event_id, target.to_text()).as_bytes());
        let hold_id = format!("hold:event-gop:{}", key.to_text());
        let object_id = ObjectId::parse(format!(
            "obj:retention-hold:{}",
            ContentDigest::sha256(hold_id.as_bytes()).to_text()
        ))?;
        let scope = format!("daemon:event:{}", event.event_id);
        let mut latest = None;
        for (batch, receipt) in &history.selection.batches {
            for delta in &batch.deltas {
                if delta.object_id != object_id {
                    continue;
                }
                let ProjectionRecordPayload::EvidenceHold(hold) =
                    self.notification_payload(delta.payload_digest, budget)?
                else {
                    return Err(invalid(
                        "native notification source hold has a mismatched family",
                    ));
                };
                if delta.family != FAMILY_EVIDENCE_HOLD
                    || delta.plane != Plane::Authority
                    || delta.operation_id.is_some()
                    || delta.witness_digest != Some(target)
                    || hold.hold_id != hold_id
                    || hold.scope != scope
                    || hold.target_digest != target
                {
                    return Err(invalid(
                        "native notification source hold identity belongs to another owner",
                    ));
                }
                if latest.is_none()
                    && (!event_sequences.contains(&receipt.sequence)
                        || !hold.active
                        || delta.prior_generation.is_some()
                        || delta.new_generation != 1)
                {
                    return Err(invalid(
                        "native notification source hold was not created by its event owner",
                    ));
                }
                latest = Some((ObjectRevision::from(delta), hold.active, receipt.sequence));
            }
        }
        let Some((revision, true, sequence)) = latest else {
            return Err(invalid(
                "native notification source hold is missing or released",
            ));
        };
        if history.current_revisions.get(&object_id) != Some(&revision) {
            return Err(invalid(
                "native notification source hold is not canonically current",
            ));
        }
        let snapshot = self.projection.try_snapshot_latest()?;
        let row = snapshot
            .get_hold(&hold_id)
            .ok_or_else(|| invalid("native notification source hold projection is absent"))?;
        if !row.active
            || row.scope != scope
            || row.target_digest != target
            || row.committed_sequence != sequence
        {
            return Err(invalid(
                "native notification source hold projection differs from canonical authority",
            ));
        }
        Ok(())
    }
}
