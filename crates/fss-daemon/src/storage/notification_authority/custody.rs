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
