#![forbid(unsafe_code)]
//! Conservative source dependencies for count/byte-bounded media chunks.
//!
//! An FSMC boundary is not a codec reset. Preserve the contiguous source chain
//! back to a chunk beginning with configured IDR syntax. This protects dependencies;
//! syntax inspection does not entropy-decode or certify every picture.
//!
//! Source verification is lazy and capped at 256 chunks / 256 MiB per proof stage,
//! cumulatively across its chains and replans. Event expansion shares the event's
//! existing byte balance. Each recovery pass, planning pass, and apply-fence check
//! has its own non-refillable balance (at most four such stages per maintenance tick).
//! The inventory index reads existing root identifiers, not all archived payloads.
//! A mixed exact-source identity at an affected sanitized-name boundary refuses;
//! an unrelated independent picture cannot hide another source's dependencies.
//!
//! Existing event holds protect all dependency bytes without changing the storage
//! format. Capacity eviction advances to an unheld dependency boundary; age expiry
//! never widens into younger footage. Missing/over-budget chains refuse the affected proof.
//! Native H3 hydration
//! still confines prediction to one immutable chunk; retaining predecessor bytes does
//! not by itself add cross-chunk visual query assembly.

#[cfg(test)]
mod tests;

use super::*;
use fss_pack::{
    DeletionTombstone, EvictionReason, MEDIA_FRAME_FLAG_DISCONTINUITY, MediaCodec,
    PACK_RETENTION_EVICTION_BATCH_DOMAIN,
};

pub(super) const DECODE_DEPENDENCY_BLOCKER: &str = "retention:codec-dependency";
const MAX_ACCESS_UNIT_BYTES: usize = 32 * 1024 * 1024;
const MAX_PARAMETER_BYTES: usize = 64 * 1024;
const MAX_ACCESS_UNIT_NALS: usize = 512;

#[derive(Clone)]
struct SourceChunk {
    digest: ContentDigest,
    sensor: String,
    stream: String,
    adapter: String,
    generation: u64,
    codec: MediaCodec,
    first: u64,
    last: u64,
    independent: bool,
    discontinuity: bool,
}

impl SourceChunk {
    fn same_source(&self, next: &Self) -> bool {
        self.sensor == next.sensor
            && self.stream == next.stream
            && self.adapter == next.adapter
            && self.generation == next.generation
            && self.codec == next.codec
    }

    fn precedes(&self, next: &Self) -> bool {
        self.same_source(next) && self.last.checked_add(1) == Some(next.first)
    }
}

/// Ordinals select a possible predecessor; verified metadata and frame sequences
/// establish its identity. A sanitized sensor name alone is never source identity.
fn root_order(id: &str) -> Result<(&str, u64), DaemonError> {
    let (group, ordinal) = id
        .rsplit_once(':')
        .filter(|(group, _)| group.starts_with("gop:"))
        .ok_or_else(missing_chain)?;
    let parsed = ordinal.parse::<u64>().map_err(|_| missing_chain())?;
    if parsed == 0 || ordinal != parsed.to_string() {
        return Err(missing_chain());
    }
    Ok((group, parsed))
}

fn missing_chain() -> DaemonError {
    CombinerError::InvalidProposal(
        "media decode dependency chain is missing, discontinuous, or exceeds its verified bound",
    )
    .into()
}

pub(super) struct ClosureScan<'a> {
    groups: BTreeMap<String, BTreeMap<u64, String>>,
    cached: BTreeMap<String, SourceChunk>,
    budget: &'a PackReadBudget,
}

impl<'a> ClosureScan<'a> {
    pub(super) fn new(
        storage: &StorageEngine,
        budget: &'a PackReadBudget,
    ) -> Result<Self, DaemonError> {
        let mut groups: BTreeMap<String, BTreeMap<u64, String>> = BTreeMap::new();
        for id in storage.candidate_roots.keys().map(String::as_str).chain(
            storage
                .pending_deletions
                .iter()
                .map(|root| root.root_id.as_str()),
        ) {
            let (group, ordinal) = root_order(id)?;
            groups
                .entry(group.to_owned())
                .or_default()
                .insert(ordinal, id.to_owned());
        }
        Ok(Self {
            groups,
            cached: BTreeMap::new(),
            budget,
        })
    }

    fn read(&mut self, storage: &StorageEngine, id: &str) -> Result<SourceChunk, DaemonError> {
        if let Some(chunk) = self.cached.get(id) {
            return Ok(chunk.clone());
        }
        if self.cached.len() >= MAX_EVENT_PIN_ROOTS {
            return Err(missing_chain());
        }
        let entry = storage.pack_store.get_root(id)?.ok_or_else(missing_chain)?;
        let record = &entry.record;
        if matches!(entry.status, RootStatus::Superseded { .. })
            || !matches!(record.kind.as_str(), "media-gop-v1" | "media-gop-v2")
        {
            return Err(missing_chain());
        }
        let metadata_digest = record.metadata_digest.ok_or_else(missing_chain)?;
        if storage
            .pack_store
            .lookup(&metadata_digest)?
            .is_none_or(|location| {
                location.object_kind != PACK_KIND_METADATA
                    || location.len > MAX_RETENTION_METADATA_BYTES
            })
        {
            return Err(missing_chain());
        }
        let metadata = storage
            .pack_store
            .read_verified_with_budget(&metadata_digest, self.budget)?;
        let ProjectionRecordPayload::FootageImport(import) =
            ProjectionRecordPayload::decode_bytes(&metadata)?
        else {
            return Err(missing_chain());
        };
        let generation = import
            .adapter_generation
            .strip_prefix("gen:")
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|generation| *generation > 0)
            .ok_or_else(missing_chain)?;
        if fss_reference::retained_source::native::native_gop_ordinal(
            id,
            &import.sensor_id,
            generation,
        )
        .is_none()
            || !import.completed
            || import.import_id != record.root_digest
            || import.manifest_digest != record.root_digest
            || import.capsule_count != record.child_count
            || import.capture_interval.latest != record.created_at_ns
            || import.total_bytes.checked_add(metadata.len() as u64)
                != Some(record.total_payload_bytes)
            || storage
                .pack_store
                .lookup(&record.root_digest)?
                .is_none_or(|location| {
                    location.object_kind != PACK_KIND_MEDIA_CHUNK
                        || location.len != import.total_bytes
                })
        {
            return Err(missing_chain());
        }
        if let Some(root) = storage.candidate_roots.get(id)
            && (root.media_digest != record.root_digest
                || root.metadata_digest != metadata_digest
                || root.capture_interval != import.capture_interval
                || storage
                    .candidates
                    .get(id)
                    .is_none_or(|candidate| candidate.sensor_id != import.sensor_id.as_str()))
        {
            return Err(missing_chain());
        }
        let source = storage
            .pack_store
            .read_verified_with_budget(&record.root_digest, self.budget)?;
        let media = MediaChunkView::parse(&source)?;
        if media.clock_basis() != ClockBasis::HostMonotonic
            || media.stream_id() != import.stream_id.as_str()
            || media.frame_count() as u64 != import.capsule_count
            || media.frame_count() == 0
            || media.window_start_ns() != import.capture_interval.earliest
            || media.window_end_ns() != import.capture_interval.latest
        {
            return Err(missing_chain());
        }
        let first = media.frame_entry(0)?;
        let synthetic = import.adapter_id == "adapter:synthetic";
        let per_frame_independent = synthetic || media.codec() == MediaCodec::Mjpeg;
        let independent = per_frame_independent
            || independent_access_unit(media.codec(), media.frame_bytes_verified(0)?);
        let mut last = first;
        for index in 0..media.frame_count() {
            let frame = media.frame_entry(index)?;
            let _ = media.frame_bytes_verified(index)?;
            if index != 0
                && (last.timestamp_ns > frame.timestamp_ns
                    || frame.sequence <= last.sequence
                    || !per_frame_independent
                        && (last.sequence.checked_add(1) != Some(frame.sequence)
                            || frame.flags & MEDIA_FRAME_FLAG_DISCONTINUITY != 0))
            {
                return Err(missing_chain());
            }
            last = frame;
        }
        let chunk = SourceChunk {
            digest: record.root_digest,
            sensor: import.sensor_id.as_str().to_owned(),
            stream: import.stream_id.as_str().to_owned(),
            adapter: import.adapter_id.clone(),
            generation,
            codec: media.codec(),
            first: first.sequence,
            last: last.sequence,
            independent,
            discontinuity: first.flags & MEDIA_FRAME_FLAG_DISCONTINUITY != 0,
        };
        self.cached.insert(id.to_owned(), chunk.clone());
        Ok(chunk)
    }

    fn collect(
        &mut self,
        storage: &StorageEngine,
        target: &str,
        closure: &mut BTreeSet<String>,
    ) -> Result<(), DaemonError> {
        let mut id = target.to_owned();
        loop {
            if closure.contains(&id) {
                return Ok(());
            }
            let current = self.read(storage, &id)?;
            closure.insert(id.clone());
            if current.independent {
                return Ok(());
            }
            if current.discontinuity {
                return Err(missing_chain());
            }
            let (group, ordinal) = root_order(&id)?;
            let previous_id = self
                .groups
                .get(group)
                .and_then(|roots| roots.range(..ordinal).next_back())
                .map(|(_, id)| id.clone())
                .ok_or_else(missing_chain)?;
            let previous = self.read(storage, &previous_id)?;
            if !previous.precedes(&current) {
                return Err(missing_chain());
            }
            id = previous_id;
        }
    }

    pub(super) fn eviction_blockers(
        &mut self,
        storage: &StorageEngine,
        removing: &BTreeSet<String>,
    ) -> Result<BTreeSet<String>, DaemonError> {
        // A removed run's last root has a surviving immediate successor. Inspect
        // that successor only: selecting all roots in a chain leaves no survivor.
        // BTree lookups cost O(selected roots * log inventory), not a full archive
        // traversal for every recovered intent.
        let mut targets = BTreeSet::new();
        let mut affected_groups = BTreeSet::new();
        for id in removing {
            let Ok((group, ordinal)) = root_order(id) else {
                continue;
            };
            let Some(roots) = self.groups.get(group) else {
                continue;
            };
            if roots.get(&ordinal) != Some(id) {
                continue;
            }
            affected_groups.insert(group.to_owned());
            if let Some((_, successor)) = roots
                .range((
                    std::ops::Bound::Excluded(ordinal),
                    std::ops::Bound::Unbounded,
                ))
                .next()
                && !removing.contains(successor)
            {
                let successor = successor.clone();
                let previous = self.read(storage, id)?;
                let next = self.read(storage, &successor)?;
                // Sanitization is not identity: an interleaved foreign IDR must not
                // hide a later dependent of the removed source. Mixed affected
                // groups refuse instead of guessing how to partition their history.
                if !previous.same_source(&next) {
                    return Err(missing_chain());
                }
                if targets.len() >= MAX_EVENT_PIN_ROOTS {
                    return Err(missing_chain());
                }
                targets.insert(successor);
            }
        }
        let mut closure = BTreeSet::new();
        for target in targets {
            self.collect(storage, &target, &mut closure)?;
        }
        // A buffered P/B picture is also a survivor. Empty/stopped sources do not
        // acquire permanent tail pins. A later event with missing sources refuses.
        for (sensor, buffer) in &storage.gop_buffers {
            let Some(frame) = buffer.first_frame() else {
                continue;
            };
            if storage.gop_adapters.get(sensor) == Some(&CameraAdapterKind::Synthetic)
                || independent_access_unit(frame.codec, &frame.encoded_payload)
            {
                continue;
            }
            // Current drivers bind the complete sensor identity in the stream ID.
            // Only a historical/custom stream may need the old group spelling: a
            // current source must not pin a different sensor's historical alias.
            let current = fss_reference::retained_source::native::native_sensor_component(sensor);
            let current_stream = format!("stream:{current}:g{}", frame.stream_generation);
            let mut parts = BTreeSet::from([current]);
            if frame.stream_id.as_str() != current_stream {
                parts.insert(sanitize_object_part(sensor.as_str()));
            }
            let groups: BTreeSet<_> = parts
                .into_iter()
                .map(|part| format!("gop:{part}:{}", frame.stream_generation))
                .collect();
            for group in groups.intersection(&affected_groups) {
                let Some(roots) = self.groups.get(group) else {
                    continue;
                };
                let id = roots
                    .last_key_value()
                    .map(|(_, id)| id.clone())
                    .ok_or_else(missing_chain)?;
                let previous = self.read(storage, &id)?;
                let adapter = storage.gop_adapters.get(sensor).ok_or_else(missing_chain)?;
                if previous.adapter != format!("adapter:{}", adapter.as_str())
                    || frame.discontinuity_before
                    || previous.sensor != sensor.as_str()
                    || previous.stream != frame.stream_id.as_str()
                    || previous.codec != frame.codec
                    || previous.generation != frame.stream_generation
                    || previous.last.checked_add(1) != Some(frame.sequence)
                    || ContentDigest::sha256(&frame.encoded_payload) != frame.source_digest
                {
                    return Err(missing_chain());
                }
                self.collect(storage, &id, &mut closure)?;
            }
        }
        Ok(closure.intersection(removing).cloned().collect())
    }

    /// Capacity policy already permits shedding unheld source windows. Quantize that
    /// selection at a dependency boundary instead of successively pinning every
    /// unheld prefix and falsely declaring the ring unreclaimable. Age-only expiry
    /// never grants authority to retire younger dependent footage.
    fn expand_capacity_selection(
        &mut self,
        storage: &StorageEngine,
        batch: &mut RetentionEvictionBatch,
        blockers: &BTreeSet<String>,
    ) -> Result<bool, DaemonError> {
        let starts: Vec<_> = batch
            .tombstones
            .iter()
            .filter(|tomb| {
                blockers.contains(&tomb.import_id)
                    && matches!(
                        tomb.reason,
                        EvictionReason::SensorQuotaExceeded
                            | EvictionReason::DeploymentQuotaExceeded
                    )
            })
            .map(|tomb| (tomb.import_id.clone(), tomb.reason))
            .collect();
        let mut removing: BTreeSet<_> = batch
            .tombstones
            .iter()
            .map(|tomb| tomb.import_id.clone())
            .collect();
        let mut visited = BTreeSet::new();
        let mut extra = Vec::new();
        for (mut id, reason) in starts {
            while visited.insert(id.clone()) {
                let (group, ordinal) = root_order(&id)?;
                let successor = self
                    .groups
                    .get(group)
                    .and_then(|roots| {
                        roots
                            .range((
                                std::ops::Bound::Excluded(ordinal),
                                std::ops::Bound::Unbounded,
                            ))
                            .next()
                    })
                    .map(|(_, id)| id.clone());
                let Some(next_id) = successor else { break };
                let next = self.read(storage, &next_id)?;
                let current = self.read(storage, &id)?;
                if !current.same_source(&next) {
                    return Err(missing_chain());
                }
                if next.independent {
                    break;
                }
                if next.discontinuity || !current.precedes(&next) {
                    return Err(missing_chain());
                }
                let Some(candidate) = storage.candidates.get(&next_id) else {
                    break;
                };
                if candidate.is_pinned() {
                    break;
                }
                if removing.insert(next_id.clone()) {
                    extra.push(capacity_tombstone(
                        candidate,
                        reason,
                        batch.evaluated_at_ns,
                    )?);
                }
                id = next_id;
            }
        }
        if extra.is_empty() {
            return Ok(false);
        }
        for tomb in extra {
            batch.reclaimable_bytes = batch
                .reclaimable_bytes
                .checked_add(tomb.byte_size)
                .ok_or(fss_pack::PackError::ArithmeticOverflow)?;
            batch.total_bytes_after = batch
                .total_bytes_after
                .checked_sub(tomb.byte_size)
                .ok_or(fss_pack::PackError::ArithmeticOverflow)?;
            if tomb.is_derived_proxy {
                batch.proxies_shed_count = batch
                    .proxies_shed_count
                    .checked_add(1)
                    .ok_or(fss_pack::PackError::ArithmeticOverflow)?;
            } else {
                batch.sources_evicted_count = batch
                    .sources_evicted_count
                    .checked_add(1)
                    .ok_or(fss_pack::PackError::ArithmeticOverflow)?;
            }
            batch.tombstones.push(tomb);
        }
        let retained: BTreeSet<_> = storage
            .candidates
            .values()
            .filter(|candidate| !removing.contains(&candidate.import_id))
            .flat_map(|candidate| candidate.object_digests.iter().copied())
            .collect();
        let selected: BTreeSet<_> = batch
            .tombstones
            .iter()
            .flat_map(|tomb| tomb.object_digests.iter().copied())
            .collect();
        batch.reclaimable_digests = selected.difference(&retained).copied().collect();
        batch.pressure_after = storage
            .retention_config
            .classify_pressure(batch.total_bytes_after);
        batch.accelerate_compaction = batch.pressure_before.should_accelerate_compaction()
            || batch.pressure_after.should_accelerate_compaction();
        Ok(true)
    }

    /// Successful irreversible removals leave this pass's index immediately, so
    /// older pending intents need not repeatedly traverse already retired tails.
    pub(super) fn retire_roots<'b>(&mut self, ids: impl Iterator<Item = &'b str>) {
        for id in ids {
            if let Ok((group, ordinal)) = root_order(id)
                && let Some(roots) = self.groups.get_mut(group)
            {
                roots.remove(&ordinal);
            }
        }
    }
}

fn capacity_tombstone(
    candidate: &RetentionCandidate,
    reason: EvictionReason,
    at: TimestampNs,
) -> Result<DeletionTombstone, DaemonError> {
    if candidate.is_pinned()
        || !matches!(
            reason,
            EvictionReason::SensorQuotaExceeded | EvictionReason::DeploymentQuotaExceeded
        )
    {
        return Err(missing_chain());
    }
    let mut encoder = CanonicalEncoder::new();
    encoder.text("fss.canonical.v1");
    encoder.text(PACK_RETENTION_EVICTION_BATCH_DOMAIN);
    encoder.text(&candidate.import_id);
    encoder.tag(reason.to_tag());
    at.encode_canonical(&mut encoder);
    let reason_digest = ContentDigest::sha256(&encoder.finish_checked()?);
    let mut object_digests = candidate.object_digests.clone();
    object_digests.sort_unstable();
    object_digests.dedup();
    Ok(DeletionTombstone {
        import_id: candidate.import_id.clone(),
        sensor_id: candidate.sensor_id.clone(),
        is_derived_proxy: candidate.is_derived_proxy,
        byte_size: candidate.byte_size,
        object_digests,
        reason,
        reason_digest,
        evicted_at_ns: at,
    })
}

impl StorageEngine {
    pub(in crate::storage) fn expand_event_decode_sources(
        &self,
        targets: &mut BTreeSet<ContentDigest>,
        budget: &PackReadBudget,
    ) -> Result<(), DaemonError> {
        let mut scan = ClosureScan::new(self, budget)?;
        let mut closure = BTreeSet::new();
        for (id, root) in &self.candidate_roots {
            if targets.contains(&root.media_digest) {
                scan.collect(self, id, &mut closure)?;
            }
        }
        let snapshot = self.projection.snapshot_latest();
        for id in closure {
            let source = scan.read(self, &id)?;
            if self
                .pack_store
                .get_root(&id)?
                .is_none_or(|entry| !matches!(entry.status, RootStatus::Live))
                || snapshot.get_footage_import(&source.digest).is_none()
            {
                return Err(missing_chain());
            }
            targets.insert(source.digest);
        }
        Ok(())
    }

    pub(in crate::storage) fn decode_eviction_blockers(
        &self,
        removing: &BTreeSet<String>,
    ) -> Result<BTreeSet<String>, DaemonError> {
        if removing.is_empty() {
            return Ok(BTreeSet::new());
        }
        let budget = PackReadBudget::new(MAX_EVENT_SOURCE_READ_BYTES);
        ClosureScan::new(self, &budget)?.eviction_blockers(self, removing)
    }

    pub(in crate::storage) fn clear_decode_dependency_pins(&mut self) {
        for candidate in self.candidates.values_mut() {
            candidate
                .held_by
                .retain(|pin| pin != DECODE_DEPENDENCY_BLOCKER);
        }
    }

    pub(in crate::storage) fn replan_with_decode_dependencies(
        &mut self,
        mut outcome: RetentionPlanOutcome,
        now: TimestampNs,
    ) -> Result<RetentionPlanOutcome, DaemonError> {
        if !matches!(
            &outcome,
            RetentionPlanOutcome::Evict(_)
                | RetentionPlanOutcome::QuotaPinned {
                    partial_eviction: Some(_),
                    ..
                }
        ) {
            return Ok(outcome);
        }
        let budget = PackReadBudget::new(MAX_EVENT_SOURCE_READ_BYTES);
        let mut scan = ClosureScan::new(self, &budget)?;
        loop {
            let batch = match &mut outcome {
                RetentionPlanOutcome::Evict(batch)
                | RetentionPlanOutcome::QuotaPinned {
                    partial_eviction: Some(batch),
                    ..
                } => batch,
                _ => return Ok(outcome),
            };
            let removing = batch
                .tombstones
                .iter()
                .map(|tomb| tomb.import_id.clone())
                .collect();
            let blockers = scan.eviction_blockers(self, &removing)?;
            if blockers.is_empty() {
                return Ok(outcome);
            }
            if scan.expand_capacity_selection(self, batch, &blockers)? {
                continue;
            }
            let mut changed = false;
            for id in blockers {
                if let Some(candidate) = self.candidates.get_mut(&id)
                    && !candidate
                        .held_by
                        .iter()
                        .any(|pin| pin == DECODE_DEPENDENCY_BLOCKER)
                {
                    candidate.held_by.push(DECODE_DEPENDENCY_BLOCKER.to_owned());
                    changed = true;
                }
            }
            if !changed {
                return Err(missing_chain());
            }
            outcome = plan_retention(
                &self.retention_config,
                &self.retention_plan_candidates_for_eviction()?,
                now,
            )?;
        }
    }
}

/// A bounded, self-configured IDR prefix. I slices, flags, CRA, and malformed headers
/// never establish a reset. Full-picture decode correctness remains the codec's job.
fn independent_access_unit(codec: MediaCodec, bytes: &[u8]) -> bool {
    if codec == MediaCodec::Mjpeg {
        return true;
    }
    if bytes.is_empty() || bytes.len() > MAX_ACCESS_UNIT_BYTES {
        return false;
    }
    match codec {
        MediaCodec::H264 => avc_idr(bytes).unwrap_or(false),
        MediaCodec::H265 => hevc_idr(bytes).unwrap_or(false),
        MediaCodec::Mjpeg => true,
    }
}

fn avc_idr(bytes: &[u8]) -> Option<bool> {
    use fss_packet::avc::{
        AvcSliceIdentity, AvcSyntaxLimits, parse_pps, parse_slice_identity, parse_sps,
    };
    let limits = AvcSyntaxLimits::default();
    let mut sps = None;
    let mut pps = None;
    let mut picture: Option<AvcSliceIdentity> = None;
    let mut first_slice = false;
    for (index, nal) in fss_codec_h264::annex_b_nal_units(bytes).enumerate() {
        if index >= MAX_ACCESS_UNIT_NALS {
            return None;
        }
        match nal.first()? & 31 {
            7 if picture.is_none() && nal.len() <= MAX_PARAMETER_BYTES => {
                sps = Some(parse_sps(nal, limits).ok()?);
                pps = None;
            }
            8 if picture.is_none() && nal.len() <= MAX_PARAMETER_BYTES => {
                pps = Some(parse_pps(nal, sps.as_ref()?, limits).ok()?);
            }
            5 => {
                let slice = parse_slice_identity(nal, sps.as_ref()?, pps.as_ref()?, limits).ok()?;
                if slice.idr_pic_id().is_none()
                    || slice.field_pic()
                    || picture.is_some_and(|previous| slice.starts_new_picture(previous))
                {
                    return None;
                }
                first_slice |= slice.first_mb_in_slice() == 0;
                picture = Some(slice);
            }
            6 | 9 | 12 => {}
            _ => return None,
        }
    }
    Some(picture.is_some() && first_slice)
}

fn hevc_idr(bytes: &[u8]) -> Option<bool> {
    use fss_codec_h265::{
        nal::{NalHeader, rbsp_from_ebsp},
        params::{parse_pps, parse_sps, parse_vps_id},
    };
    let mut vps = None;
    let mut sps = None;
    let mut pps = None;
    let mut picture_type = None;
    let mut first_slices = 0;
    for (index, nal) in fss_codec_h265::annex_b_nal_units(bytes).enumerate() {
        if index >= MAX_ACCESS_UNIT_NALS {
            return None;
        }
        let (header, ebsp) = NalHeader::split(nal).ok()?;
        if header.layer_id != 0 {
            return None;
        }
        match header.unit_type {
            32..=34 if picture_type.is_none() && nal.len() <= MAX_PARAMETER_BYTES => {
                let rbsp = rbsp_from_ebsp(ebsp, MAX_PARAMETER_BYTES).ok()?;
                match header.unit_type {
                    32 => {
                        vps = Some(parse_vps_id(&rbsp).ok()?);
                        sps = None;
                        pps = None;
                    }
                    33 => {
                        let parsed = parse_sps(&rbsp).ok()?;
                        if Some(parsed.vps_id) != vps {
                            return None;
                        }
                        sps = Some(parsed);
                        pps = None;
                    }
                    34 => {
                        let parsed = parse_pps(&rbsp).ok()?;
                        if parsed.sps_id != sps.as_ref()?.id {
                            return None;
                        }
                        parsed.validate(sps.as_ref()?).ok()?;
                        pps = Some(parsed);
                    }
                    _ => return None,
                }
            }
            19 | 20 => {
                let prefix =
                    fss_packet::hevc::parse_slice_prefix(nal, MAX_ACCESS_UNIT_BYTES).ok()?;
                if prefix.pps_id != pps.as_ref()?.id
                    || picture_type.is_some_and(|kind| kind != header.unit_type)
                    || picture_type.is_none() && !prefix.first_slice
                {
                    return None;
                }
                first_slices += usize::from(prefix.first_slice);
                picture_type = Some(header.unit_type);
            }
            35 | 38 | 39 | 40 => {}
            _ => return None,
        }
    }
    Some(picture_type.is_some() && first_slices == 1)
}
