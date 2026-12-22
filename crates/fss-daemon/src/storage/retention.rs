#![forbid(unsafe_code)]
//! Rebuildable media retention, durable pins, and canonical retirement before pack reclaim.

mod decode_closure;
mod event_release;
mod recovery;
#[cfg(test)]
mod tests;

use decode_closure::DECODE_DEPENDENCY_BLOCKER;
pub use event_release::{EventHoldReleaseEntry, EventHoldReleasePreview, EventHoldReleaseReport};
use recovery::{PENDING_RETIREMENT_BLOCKER, RETENTION_INTENT_PREFIX, UNPROVEN_RETIREMENT_BLOCKER};
pub(super) use recovery::{RetentionIntent, recover_retention_intents};

use std::collections::BTreeSet;

use fss_core::ClockBasis;
use fss_ipc::{CameraRetentionForecast, OldestRetentionWindow};
use fss_pack::{MediaChunkView, PackReadBudget, RootStatus};
use fss_projection_store::{
    CombinerError, DeletionTarget, DeletionTombstonePayload, EvidenceHoldPayload,
    FAMILY_DELETION_TOMBSTONE, FAMILY_EVIDENCE_HOLD,
};

use super::*;

const EVENT_HOLD_SCOPE: &str = "daemon:event:";
const LEGACY_HOLD_BLOCKER: &str = "recovery:legacy-hold-state-unverified";
const HISTORY_CANDIDATE: &str = "retention:canonical-history";
const CATALOG_REFERENCE_BLOCKER: &str = "retention:live-catalog-reference";
const MAX_RETENTION_METADATA_BYTES: u64 = 64 * 1024;
const MAX_EVENT_PIN_ROOTS: usize = 256;
const MAX_EVENT_SOURCE_READ_BYTES: u64 = 256 * 1024 * 1024;

pub(super) struct RetainedRoot {
    pub(super) media_digest: ContentDigest,
    pub(super) metadata_digest: ContentDigest,
    pub(super) capture_interval: CaptureInterval,
    pub(super) legacy_hold_state: bool,
}

pub(super) struct RetiredRoot {
    root_id: String,
    media_digest: ContentDigest,
    metadata_digest: Option<ContentDigest>,
}

type RecoveredRetention = (
    BTreeMap<String, RetentionCandidate>,
    BTreeMap<String, RetainedRoot>,
    Vec<RetiredRoot>,
    u64,
);

/// Visit the entire catalog in bounded pages. Metadata is content-verified before it can
/// influence capacity or deletion; opening refuses an incomplete/corrupt live GOP closure.
pub(super) fn recover_retained_roots(
    packs: &PackStore,
    head_sequence: u64,
) -> Result<RecoveredRetention, DaemonError> {
    let mut pending_deletions = Vec::new();
    let mut candidates = BTreeMap::new();
    let mut roots = BTreeMap::new();
    let mut max_sequence = head_sequence;
    let mut cursor: Option<String> = None;
    loop {
        let page = packs.list_roots(cursor.as_deref(), 512)?;
        for entry in page.entries {
            max_sequence = max_sequence.max(entry.sequence);
            let record = entry.record;
            if let Some(rest) = record.root_id.strip_prefix("gop:")
                && let Some(tail) = rest.rsplit(':').next()
                && let Ok(sequence) = tail.parse::<u64>()
            {
                max_sequence = max_sequence.max(sequence);
            }
            if matches!(entry.status, RootStatus::Tombstoned { .. })
                && record.root_id.starts_with("gop:")
                && record.kind == "media-gop-v2"
                && packs.object_tombstone(&record.root_digest)?.is_none()
            {
                pending_deletions.push(RetiredRoot {
                    root_id: record.root_id.clone(),
                    media_digest: record.root_digest,
                    metadata_digest: record.metadata_digest,
                });
            }
            if !matches!(entry.status, RootStatus::Live)
                || !record.root_id.starts_with("gop:")
                || !matches!(record.kind.as_str(), "media-gop-v1" | "media-gop-v2")
            {
                continue;
            }
            let invalid = || DaemonError::InvalidConfig {
                detail: format!(
                    "cannot recover verified retention metadata for {}",
                    record.root_id
                ),
            };
            let metadata_digest = record.metadata_digest.ok_or_else(invalid)?;
            let metadata = packs.read_verified_with_budget(
                &metadata_digest,
                &PackReadBudget::new(MAX_RETENTION_METADATA_BYTES),
            )?;
            let ProjectionRecordPayload::FootageImport(import) =
                ProjectionRecordPayload::decode_bytes(&metadata)?
            else {
                return Err(invalid());
            };
            if !import.completed
                || import.import_id != record.root_digest
                || import.manifest_digest != record.root_digest
                || import.capsule_count != record.child_count
                || import.capture_interval.latest != record.created_at_ns
                || import.total_bytes.checked_add(metadata.len() as u64)
                    != Some(record.total_payload_bytes)
                || packs.lookup(&record.root_digest)?.is_none_or(|location| {
                    location.len != import.total_bytes
                        || location.object_kind != PACK_KIND_MEDIA_CHUNK
                })
            {
                return Err(invalid());
            }
            let candidate = RetentionCandidate {
                import_id: record.root_id.clone(),
                sensor_id: import.sensor_id.as_str().to_owned(),
                capture_end_ns: import.capture_interval.latest,
                byte_size: import.total_bytes,
                // Canonical FSPP payloads are permanent replay inputs, never media garbage.
                object_digests: vec![record.root_digest],
                is_derived_proxy: false,
                held_by: Vec::new(),
                active_obligation_ids: Vec::new(),
                active_event_ids: Vec::new(),
            };
            candidate.validate()?;
            candidates.insert(record.root_id.clone(), candidate);
            roots.insert(
                record.root_id,
                RetainedRoot {
                    media_digest: record.root_digest,
                    metadata_digest,
                    capture_interval: import.capture_interval,
                    legacy_hold_state: record.kind == "media-gop-v1",
                },
            );
        }
        if !page.has_more {
            break;
        }
        let next = page.next_cursor.ok_or_else(|| DaemonError::InvalidConfig {
            detail: "retention catalog scan did not return its continuation cursor".to_owned(),
        })?;
        if cursor.as_ref().is_some_and(|previous| next <= *previous) {
            return Err(DaemonError::InvalidConfig {
                detail: "retention catalog scan did not advance".to_owned(),
            });
        }
        cursor = Some(next);
    }
    let next = max_sequence
        .checked_add(1)
        .ok_or_else(|| DaemonError::InvalidConfig {
            detail: "retention sequence space exhausted".to_owned(),
        })?;
    Ok((candidates, roots, pending_deletions, next.max(1)))
}

impl StorageEngine {
    /// Summarizes the retained GOPs for the requested sensors after recovery or maintenance.
    /// Candidate pins reflect that assessment. The planner checks catalog references again
    /// before deletion, and byte pressure may select a window before its time deadline.
    pub fn camera_retention_forecasts<'a>(
        &self,
        sensors: impl Iterator<Item = &'a SensorId>,
        assessed_at: TimestampNs,
    ) -> BTreeMap<String, CameraRetentionForecast> {
        let mut rows = BTreeMap::new();
        for sensor in sensors {
            let id = sensor.as_str();
            let (retain_hot_ns, max_sensor_bytes) = self.retention_config.policy_for_sensor(id);
            rows.insert(
                id.to_owned(),
                CameraRetentionForecast {
                    camera_id: id.to_owned(),
                    assessed_at_ns: assessed_at.0,
                    retain_hot_ns,
                    max_sensor_bytes,
                    retained_windows: 0,
                    retained_bytes: 0,
                    oldest: None,
                },
            );
        }
        for (root_id, root) in &self.candidate_roots {
            let Some(candidate) = self.candidates.get(root_id) else {
                continue;
            };
            let Some(row) = rows.get_mut(&candidate.sensor_id) else {
                continue;
            };
            row.retained_windows = row.retained_windows.saturating_add(1);
            row.retained_bytes = row.retained_bytes.saturating_add(candidate.byte_size);
            // Catalog ids iterate in lexical order, matching the planner's tie-break.
            if row
                .oldest
                .as_ref()
                .is_none_or(|oldest| candidate.capture_end_ns.0 < oldest.capture_end_ns)
            {
                row.oldest = Some(OldestRetentionWindow {
                    capture_start_ns: root.capture_interval.earliest.0,
                    capture_end_ns: candidate.capture_end_ns.0,
                    age_deadline_ns: self.retention_config.age_deadline(candidate).0,
                    known_pin: candidate.is_pinned(),
                });
            }
        }
        rows
    }

    /// Protected media bytes at the last retention assessment and this camera's effective cap.
    #[must_use]
    pub fn camera_retention_quota(&self, sensor: &SensorId) -> (u64, u64) {
        let (_, cap) = self.retention_config.policy_for_sensor(sensor.as_str());
        (
            self.sensor_pinned_bytes
                .get(sensor.as_str())
                .copied()
                .unwrap_or(0),
            cap,
        )
    }

    /// A camera cannot retain another window while protected footage alone fills its cap.
    #[must_use]
    pub fn is_camera_quota_pinned(&self, sensor: &SensorId) -> bool {
        let (pinned, cap) = self.camera_retention_quota(sensor);
        pinned >= cap
    }

    pub(super) fn assess_retention_pressure(&mut self, current: &[RetentionCandidate]) -> u64 {
        let mut used = 0_u64;
        let mut pinned = 0_u64;
        self.sensor_pinned_bytes.clear();
        for candidate in current {
            used = used.saturating_add(candidate.byte_size);
            if candidate.is_pinned() {
                pinned = pinned.saturating_add(candidate.byte_size);
                if candidate.import_id != HISTORY_CANDIDATE {
                    let bytes = self
                        .sensor_pinned_bytes
                        .entry(candidate.sensor_id.clone())
                        .or_default();
                    *bytes = bytes.saturating_add(candidate.byte_size);
                }
            }
        }
        self.pressure = self.retention_config.classify_pressure(used);
        let blocked = self.pressure == CapacityPressure::Critical
            && current.iter().all(RetentionCandidate::is_pinned);
        self.pinned_bytes.store(pinned, Ordering::Release);
        self.quota_pinned.store(blocked, Ordering::Release);
        self.ingest_paused_reason = blocked.then_some(fss_pack::ERR_STORAGE_QUOTA_PINNED_001);
        pinned
    }

    /// Bring the running writer to the same admission decision as a cold owner after
    /// a hold transition. The caller still owns the publication fence. This does not
    /// run maintenance, evict anything or grant authority to release another hold.
    pub(super) fn refresh_hold_admission(&mut self) -> Result<(), DaemonError> {
        self.refresh_retention_pins()?;
        // Rebuilding the native pins clears catalog blockers. Recheck live aliases
        // before treating a release as spare capacity, including at exact equality.
        self.refresh_catalog_reference_pins()?;
        let current = self.retention_plan_candidates()?;
        self.assess_retention_pressure(&current);
        Ok(())
    }

    // At exactly the cap the eviction planner need not select any victim. An external
    // catalog root can nevertheless pin the whole camera, so check references then too.
    pub(super) fn camera_at_retention_cap(&self) -> bool {
        let mut used_by_sensor = BTreeMap::new();
        for candidate in self.candidates.values() {
            let bytes = used_by_sensor
                .entry(candidate.sensor_id.as_str())
                .or_insert(0_u64);
            *bytes = bytes.saturating_add(candidate.byte_size);
            let (_, cap) = self
                .retention_config
                .policy_for_sensor(&candidate.sensor_id);
            if *bytes >= cap {
                return true;
            }
        }
        false
    }

    /// Durably creates or releases a hold on a retained media closure. The hold identity
    /// cannot be redirected to another target; releasing a hold requires its original target.
    /// The explicit authority context is checked by the canonical commit owner.
    pub fn set_candidate_hold(
        &mut self,
        import_id: &str,
        hold_id: impl Into<String>,
        active: bool,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<bool, DaemonError> {
        self.change_candidate_hold(import_id, hold_id.into(), active, Some((cx, tree)))
    }

    pub(super) fn change_candidate_hold(
        &mut self,
        import_id: &str,
        hold_id: String,
        active: bool,
        authority: Option<(&AuthorityCx, &RegionTree)>,
    ) -> Result<bool, DaemonError> {
        let gate = Arc::clone(&self.retention_gate);
        let _guard = gate.lock().map_err(|_| DaemonError::LockPoisoned {
            component: "retention_gate",
        })?;
        if let Some((cx, tree)) = authority
            && cx.is_cancel_requested(tree)?
        {
            return Err(fss_projection_store::CombinerError::Cancelled.into());
        }
        let (target, at) = if let Some(candidate) = self.candidates.get(import_id) {
            let Some(&target) = candidate.object_digests.first() else {
                return Ok(false);
            };
            (target, candidate.capture_end_ns)
        } else if let Some(pending) = self
            .pending_deletions
            .iter()
            .find(|pending| pending.root_id == import_id)
        {
            let Some(entry) = self.pack_store.get_root(import_id)? else {
                return Ok(false);
            };
            (pending.media_digest, entry.record.created_at_ns)
        } else {
            return Ok(false);
        };
        if active && self.pack_store.object_tombstone(&target)?.is_some() {
            return Err(DaemonError::InvalidConfig {
                detail: "cannot hold a source whose object deletion is already committed"
                    .to_owned(),
            });
        }
        let snapshot = self.projection.snapshot_latest();
        if let Some(previous) = snapshot.get_hold(&hold_id) {
            if previous.target_digest != target || previous.scope.starts_with(EVENT_HOLD_SCOPE) {
                return Err(DaemonError::InvalidConfig {
                    detail: "hold identity belongs to another target or an event evidence closure"
                        .to_owned(),
                });
            }
            if previous.active == active {
                self.refresh_hold_admission()?;
                return Ok(true);
            }
        }
        let hold_identity = hold_id.clone();
        let (object, delta) =
            self.hold_delta(hold_id, "daemon:media-gop".to_owned(), target, active, at)?;
        let object_id = delta.object_id.clone();
        let generation = delta.new_generation;
        let proposal = CommitProposal {
            request_digest: delta.payload_digest,
            sensor_scope: "retention:hold".to_owned(),
            objects: vec![object],
            batch_id_prefix: format!("retention-hold-g{generation}"),
            deltas: vec![delta],
        };
        match authority {
            Some((cx, tree)) => {
                self.combiner.submit_with_authority(cx, tree, proposal)?;
            }
            None => {
                self.combiner.submit(proposal)?;
            }
        }
        self.record_object_generation(object_id, generation)?;
        // Explicit, caller-registered candidates have no catalog reconstruction contract.
        if !self.candidate_roots.contains_key(import_id)
            && let Some(candidate) = self.candidates.get_mut(import_id)
        {
            candidate.held_by.retain(|id| id != &hold_identity);
            if active {
                candidate.held_by.push(hold_identity);
            }
        }
        self.refresh_hold_admission()?;
        Ok(true)
    }

    /// Build hold metadata and its canonical delta without publishing either separately.
    fn hold_delta(
        &mut self,
        hold_id: String,
        scope: String,
        target_digest: ContentDigest,
        active: bool,
        at: TimestampNs,
    ) -> Result<(OwnedPackObject, EvidenceDelta), DaemonError> {
        if hold_id.is_empty() || hold_id.len() > 256 || hold_id.chars().any(char::is_control) {
            return Err(DaemonError::InvalidConfig {
                detail: "retention hold identifier must be nonempty and at most 256 bytes"
                    .to_owned(),
            });
        }
        let id_digest = ContentDigest::sha256(hold_id.as_bytes());
        let object_id = ObjectId::parse(format!("obj:retention-hold:{}", id_digest.to_text()))?;
        let (prior_generation, new_generation) = self.next_object_generation(&object_id)?;
        let bytes = ProjectionRecordPayload::EvidenceHold(EvidenceHoldPayload {
            hold_id,
            scope,
            target_digest,
            active,
        })
        .encode_bytes()?;
        let payload_digest = ContentDigest::sha256(&bytes);
        Ok((
            OwnedPackObject::with_digest(PACK_KIND_METADATA, 0, bytes, payload_digest),
            EvidenceDelta {
                delta_id: format!(
                    "delta:retention-hold:{}:{new_generation}",
                    id_digest.to_text()
                ),
                family: FAMILY_EVIDENCE_HOLD.to_owned(),
                object_id,
                prior_generation,
                new_generation,
                validity: CaptureInterval::new(at, at)?,
                plane: Plane::Authority,
                payload_digest,
                witness_digest: Some(target_digest),
                operation_id: None,
            },
        ))
    }

    /// Pin every verified GOP intersecting the event interval on its contributing sensors.
    /// Explicit capsule citations must resolve to retained source bytes; unrelated newer
    /// footage cannot stand in for missing custody. Event and pins publish atomically.
    pub(super) fn append_event_pins(
        &mut self,
        event: &EventHypothesis,
        sensors: &[SensorId],
        proposal: &mut CommitProposal,
    ) -> Result<Vec<(ObjectId, u64)>, DaemonError> {
        if event.state != EventState::Corroborated {
            return Ok(Vec::new());
        }
        let targets = self.event_source_targets(event, sensors)?;
        let snapshot = self.projection.snapshot_latest();
        let scope = format!("{EVENT_HOLD_SCOPE}{}", event.event_id.as_str());
        let mut generations = Vec::new();
        for target in targets {
            let key = ContentDigest::sha256(
                format!("{}\0{}", event.event_id.as_str(), target.to_text()).as_bytes(),
            );
            let hold_id = format!("hold:event-gop:{}", key.to_text());
            if let Some(hold) = snapshot.get_hold(&hold_id) {
                // A released hold still owns its identity. Never redirect an operator or
                // another event's protection into this event's automatically managed pin.
                if hold.target_digest != target || hold.scope != scope {
                    return Err(DaemonError::InvalidConfig {
                        detail: "event evidence hold identity belongs to another target or scope"
                            .to_owned(),
                    });
                }
                if hold.active {
                    continue;
                }
            }
            let (object, delta) =
                self.hold_delta(hold_id, scope.clone(), target, true, event.interval.latest)?;
            generations.push((delta.object_id.clone(), delta.new_generation));
            proposal.objects.push(object);
            proposal.deltas.push(delta);
        }
        Ok(generations)
    }

    fn event_source_targets(
        &self,
        event: &EventHypothesis,
        sensors: &[SensorId],
    ) -> Result<BTreeSet<ContentDigest>, DaemonError> {
        let requested: BTreeSet<_> = sensors.iter().map(SensorId::as_str).collect();
        let mut covered = BTreeSet::new();
        let mut missing_capsules: BTreeSet<_> = event
            .evidence
            .iter()
            .filter_map(|evidence| evidence.capsule_digest)
            .collect();
        let mut targets = BTreeSet::new();
        let budget = PackReadBudget::new(MAX_EVENT_SOURCE_READ_BYTES);
        let snapshot = self.projection.snapshot_latest();
        for (id, root) in &self.candidate_roots {
            let Some(candidate) = self.candidates.get(id) else {
                continue;
            };
            if !requested.contains(candidate.sensor_id.as_str())
                || root.capture_interval.latest < event.interval.earliest
                || event.interval.latest < root.capture_interval.earliest
            {
                continue;
            }
            if targets.len() >= MAX_EVENT_PIN_ROOTS {
                return Err(CombinerError::InvalidProposal(
                    "event source closure exceeds the retained GOP limit",
                )
                .into());
            }
            let invalid =
                || CombinerError::InvalidProposal("event source lacks a verified live GOP closure");
            let catalog = self.pack_store.get_root(id)?.ok_or_else(invalid)?;
            if !matches!(catalog.status, RootStatus::Live)
                || catalog.record.root_digest != root.media_digest
                || catalog.record.metadata_digest != Some(root.metadata_digest)
                || snapshot.get_footage_import(&root.media_digest).is_none()
            {
                return Err(invalid().into());
            }
            // The interval cache comes only from canonical import metadata. Recheck the
            // immutable descriptor and FSMC clock basis before using host-time overlap.
            let metadata = self
                .pack_store
                .read_verified_with_budget(&root.metadata_digest, &budget)?;
            let ProjectionRecordPayload::FootageImport(import) =
                ProjectionRecordPayload::decode_bytes(&metadata)?
            else {
                return Err(invalid().into());
            };
            if !import.completed
                || import.import_id != root.media_digest
                || import.manifest_digest != root.media_digest
                || import.sensor_id.as_str() != candidate.sensor_id
                || import.capture_interval != root.capture_interval
                || import.capsule_count != catalog.record.child_count
                || import.capture_interval.latest != catalog.record.created_at_ns
            {
                return Err(invalid().into());
            }
            let source = self
                .pack_store
                .read_verified_with_budget(&root.media_digest, &budget)?;
            let media = MediaChunkView::parse(&source)?;
            if media.clock_basis() != ClockBasis::HostMonotonic
                || media.stream_id() != import.stream_id.as_str()
                || media.frame_count() as u64 != import.capsule_count
                || media.window_start_ns() != root.capture_interval.earliest
                || media.window_end_ns() != root.capture_interval.latest
                || source.len() as u64 != import.total_bytes
            {
                return Err(invalid().into());
            }
            missing_capsules.remove(&root.media_digest);
            for index in 0..media.frame_count() {
                let entry = media.frame_entry(index)?;
                if !missing_capsules.contains(&entry.digest)
                    || entry.timestamp_ns < event.interval.earliest
                    || event.interval.latest < entry.timestamp_ns
                {
                    continue;
                }
                // A frame-table digest alone is not custody of the cited source bytes.
                let _ = media.frame_bytes_verified(index)?;
                missing_capsules.remove(&entry.digest);
            }
            covered.insert(candidate.sensor_id.as_str());
            targets.insert(root.media_digest);
        }
        if requested.is_empty() || covered != requested || !missing_capsules.is_empty() {
            return Err(CombinerError::InvalidProposal(
                "corroborated event source is not retained for its interval and capsule citations",
            )
            .into());
        }
        self.expand_event_decode_sources(&mut targets, &budget)?;
        Ok(targets)
    }

    /// Materialize active canonical holds, preserving explicit caller-owned candidates.
    /// Legacy GOPs predate durable pins: unknown old hold state is an explicit blocker,
    /// never interpreted as evidence that no hold existed.
    pub(super) fn refresh_retention_pins(&mut self) -> Result<(), DaemonError> {
        let repair = self.repair_protection()?;
        let snapshot = self.projection.snapshot_latest();
        for candidate in self.candidates.values_mut() {
            candidate
                .held_by
                .retain(|id| id != CATALOG_REFERENCE_BLOCKER);
        }
        let mut by_digest: BTreeMap<ContentDigest, Vec<String>> = BTreeMap::new();
        for (id, root) in &self.candidate_roots {
            if let Some(candidate) = self.candidates.get_mut(id) {
                // A maintenance plan's transient codec pins remain effective through
                // its publication fence. The next pass clears and rebuilds them.
                candidate
                    .held_by
                    .retain(|pin| pin == DECODE_DEPENDENCY_BLOCKER);
                candidate.active_event_ids.clear();
                candidate.active_obligation_ids = repair
                    .obligations_for(&self.pack_store, [root.media_digest, root.metadata_digest])?;
                if root.legacy_hold_state {
                    candidate.held_by.push(LEGACY_HOLD_BLOCKER.to_owned());
                }
            }
            by_digest
                .entry(root.media_digest)
                .or_default()
                .push(id.clone());
            by_digest
                .entry(root.metadata_digest)
                .or_default()
                .push(id.clone());
        }
        for hold in snapshot.holds().filter(|hold| hold.active) {
            if let Some(ids) = by_digest.get(&hold.target_digest) {
                for id in ids {
                    if let Some(candidate) = self.candidates.get_mut(id) {
                        if let Some(event_id) = hold.scope.strip_prefix(EVENT_HOLD_SCOPE) {
                            candidate.active_event_ids.push(event_id.to_owned());
                        } else {
                            candidate.held_by.push(hold.hold_id.clone());
                        }
                    }
                }
            }
        }
        let pending: BTreeSet<_> = self
            .retention_intents
            .values()
            .flat_map(RetentionIntent::root_ids)
            .collect();
        for (id, root) in &self.candidate_roots {
            if let Some(candidate) = self.candidates.get_mut(id) {
                if pending.contains(id.as_str()) {
                    candidate
                        .held_by
                        .push(PENDING_RETIREMENT_BLOCKER.to_owned());
                } else if snapshot.get_footage_import(&root.media_digest).is_none() {
                    // Historical target-only deletions lack the exact original catalog
                    // intent. Absence is a blocker, never new physical deletion authority.
                    candidate
                        .held_by
                        .push(UNPROVEN_RETIREMENT_BLOCKER.to_owned());
                }
            }
        }
        for candidate in self.candidates.values_mut() {
            candidate.held_by.sort();
            candidate.held_by.dedup();
            candidate.active_event_ids.sort();
            candidate.active_event_ids.dedup();
        }
        Ok(())
    }

    /// Before an eviction pass, protect source closures also referenced by live catalog
    /// roots outside this owner's candidate inventory. This scan is paged and is skipped
    /// until eviction or camera saturation warrants it.
    pub(super) fn refresh_catalog_reference_pins(&mut self) -> Result<(), DaemonError> {
        let mut referenced = BTreeSet::new();
        let mut cursor: Option<String> = None;
        loop {
            let page = self.pack_store.list_live_roots(cursor.as_deref(), 512)?;
            for entry in page.entries {
                if !self.candidates.contains_key(&entry.record.root_id) {
                    referenced.insert(entry.record.root_digest);
                    if let Some(digest) = entry.record.metadata_digest {
                        referenced.insert(digest);
                    }
                }
            }
            if !page.has_more {
                break;
            }
            let next = page.next_cursor.ok_or_else(|| DaemonError::InvalidConfig {
                detail: "retention reference scan omitted its continuation cursor".to_owned(),
            })?;
            if cursor.as_ref().is_some_and(|previous| next <= *previous) {
                return Err(DaemonError::InvalidConfig {
                    detail: "retention reference scan did not advance".to_owned(),
                });
            }
            cursor = Some(next);
        }
        for (id, candidate) in &mut self.candidates {
            if candidate
                .object_digests
                .iter()
                .any(|digest| referenced.contains(digest))
                || self
                    .candidate_roots
                    .get(id)
                    .is_some_and(|root| referenced.contains(&root.metadata_digest))
            {
                candidate.held_by.push(CATALOG_REFERENCE_BLOCKER.to_owned());
                candidate.held_by.sort();
                candidate.held_by.dedup();
            }
        }
        Ok(())
    }

    /// Reconcile an interrupted physical tombstone batch in this running owner. Roots
    /// already durably retired must not be planned again with a different reason digest.
    pub(super) fn synchronize_retired_roots(&mut self) -> Result<(), DaemonError> {
        let mut retired = Vec::new();
        for (id, root) in &self.candidate_roots {
            if self
                .pack_store
                .get_root(id)?
                .is_some_and(|entry| matches!(entry.status, RootStatus::Tombstoned { .. }))
            {
                if !root.legacy_hold_state
                    && !self
                        .pending_deletions
                        .iter()
                        .any(|pending| pending.root_id == *id)
                {
                    self.pending_deletions.push(RetiredRoot {
                        root_id: id.clone(),
                        media_digest: root.media_digest,
                        metadata_digest: Some(root.metadata_digest),
                    });
                }
                retired.push(id.clone());
            }
        }
        for id in retired {
            self.candidate_roots.remove(&id);
            self.candidates.remove(&id);
        }
        Ok(())
    }

    /// Complete only canonical retirements that are still unheld at this authority anchor.
    /// Storage open or the maintenance/forwarding gate keeps the owned writers quiescent.
    /// Bytes awaiting a later hold release remain in protected capacity accounting.
    pub(super) fn resume_pending_retention_deletions(&mut self) -> Result<(), DaemonError> {
        if self.pending_deletions.is_empty() {
            return Ok(());
        }
        let repair = self.repair_protection()?;
        let snapshot = self.projection.snapshot_latest();
        let held: BTreeSet<_> = snapshot
            .holds()
            .filter(|hold| hold.active)
            .map(|hold| hold.target_digest)
            .collect();
        let retained: BTreeSet<_> = self
            .candidates
            .values()
            .flat_map(|candidate| candidate.object_digests.iter().copied())
            .collect();
        let exact_sources: BTreeSet<_> = self
            .retention_intents
            .values()
            .map(|intent| intent.source)
            .collect();
        let decode_budget = PackReadBudget::new(MAX_EVENT_SOURCE_READ_BYTES);
        let mut decode_scan = decode_closure::ClosureScan::new(self, &decode_budget)?;
        let mut completed = BTreeSet::new();
        let mut pending: Vec<_> = self.pending_deletions.iter().collect();
        pending.sort_by_key(|root| {
            root.root_id
                .rsplit_once(':')
                .and_then(|(_, ordinal)| ordinal.parse::<u64>().ok())
                .unwrap_or(0)
        });
        for root in pending.into_iter().rev() {
            // A source's grouped intent may be blocked by another root's metadata hold
            // or reference. Per-root legacy cleanup must not bypass that broader closure.
            if exact_sources.contains(&root.media_digest) {
                continue;
            }
            // An object tombstone is already irreversible. Repair any index removal
            // interrupted after its fsync, without granting a new deletion.
            if self
                .pack_store
                .object_tombstone(&root.media_digest)?
                .is_some()
            {
                let _ = self
                    .pack_store
                    .resume_root_object_deletion(&root.root_id, root.media_digest)?;
                decode_scan.retire_roots(std::iter::once(root.root_id.as_str()));
                completed.insert(root.root_id.clone());
                continue;
            }
            if snapshot.get_footage_import(&root.media_digest).is_some()
                || held.contains(&root.media_digest)
                || root
                    .metadata_digest
                    .is_some_and(|digest| held.contains(&digest))
                || retained.contains(&root.media_digest)
                || repair.protects(
                    &self.pack_store,
                    std::iter::once(root.media_digest).chain(root.metadata_digest),
                )?
            {
                continue;
            }
            let removing = BTreeSet::from([root.root_id.clone()]);
            if !decode_scan.eviction_blockers(self, &removing)?.is_empty() {
                continue;
            }
            let _ = self
                .pack_store
                .resume_root_object_deletion(&root.root_id, root.media_digest)?;
            if self
                .pack_store
                .object_tombstone(&root.media_digest)?
                .is_some()
            {
                let head = self.projection.head_anchor();
                let _ = self.live_search.retract_source_and_checkpoint(
                    head.commit_sequence,
                    head.authority_root,
                    1,
                    1,
                    format!("ev:{}", root.media_digest.to_text()),
                    "retention_tombstone",
                );
                decode_scan.retire_roots(std::iter::once(root.root_id.as_str()));
                completed.insert(root.root_id.clone());
            }
        }
        self.pending_deletions
            .retain(|root| !completed.contains(&root.root_id));
        Ok(())
    }

    /// Non-media payload and the minimum bytes needed to store the entire live index.
    /// Both measurements use the same inventory. Compaction can discard old copies and
    /// rewrite footers, but each live object still needs one record header and trailer.
    fn protected_payload_and_record_floor(&self) -> Result<(u64, u64), DaemonError> {
        let mut digests = BTreeSet::new();
        let mut media_bytes = 0_u64;
        for root in self.candidate_roots.values() {
            if digests.insert(root.media_digest)
                && let Some(location) = self.pack_store.lookup(&root.media_digest)?
            {
                media_bytes = media_bytes.saturating_add(location.len);
            }
        }
        let inventory = self.pack_store.telemetry_snapshot()?;
        let framing = (inventory.indexed_objects as u64)
            .saturating_mul(fss_pack::PACK_RECORD_OVERHEAD_LEN as u64);
        Ok((
            inventory.total_payload_bytes.saturating_sub(media_bytes),
            inventory.total_payload_bytes.saturating_add(framing),
        ))
    }

    pub(super) fn accounted_ring_bytes(&self) -> Result<u64, DaemonError> {
        let (protected, _) = self.protected_payload_and_record_floor()?;
        Ok(self
            .candidates
            .values()
            .fold(protected, |bytes, candidate| {
                bytes.saturating_add(candidate.byte_size)
            }))
    }

    pub(super) fn retention_plan_candidates(&self) -> Result<Vec<RetentionCandidate>, DaemonError> {
        let mut candidates: Vec<_> = self.candidates.values().cloned().collect();
        let (mut protected, floor) = self.protected_payload_and_record_floor()?;
        // The eviction planner already sees physical pack usage. Once no victim
        // remains, do not resume ingest into a deployment that cannot fit even
        // one copy of its protected records. Keep logical and per-camera meters
        // unchanged, and never count stale copies or spare pack space as a pin.
        if floor >= self.retention_config.max_total_deployment_bytes
            && candidates.iter().all(RetentionCandidate::is_pinned)
        {
            let media = candidates
                .iter()
                .fold(0_u64, |bytes, c| bytes.saturating_add(c.byte_size));
            protected = protected.max(floor.saturating_sub(media));
        }
        if protected > 0 {
            candidates.push(RetentionCandidate {
                import_id: HISTORY_CANDIDATE.to_owned(),
                sensor_id: HISTORY_CANDIDATE.to_owned(),
                capture_end_ns: TimestampNs(0),
                byte_size: protected,
                object_digests: Vec::new(),
                is_derived_proxy: false,
                held_by: vec!["retention:canonical-replay-inputs".to_owned()],
                active_obligation_ids: Vec::new(),
                active_event_ids: Vec::new(),
            });
        }
        Ok(candidates)
    }

    /// Candidates presented to `plan_retention` when deciding which unpinned media closures to
    /// evict: accounts for physical `.fssp` packfile framing overhead so on-disk usage stays
    /// within the deployment ceiling without inflating logical `ring_used_bytes` or triggering
    /// false `StorageQuotaPinned` pauses from reclaimable pack overhead.
    pub(super) fn retention_plan_candidates_for_eviction(
        &self,
    ) -> Result<Vec<RetentionCandidate>, DaemonError> {
        let mut candidates = self.retention_plan_candidates()?;
        let logical_total = candidates
            .iter()
            .fold(0_u64, |sum, c| sum.saturating_add(c.byte_size));
        let physical_overhead = self
            .pack_store
            .on_disk_pack_bytes()?
            .saturating_sub(logical_total);
        if physical_overhead > 0 {
            if let Some(history) = candidates
                .iter_mut()
                .find(|c| c.import_id == HISTORY_CANDIDATE)
            {
                history.byte_size = history.byte_size.saturating_add(physical_overhead);
            } else {
                candidates.push(RetentionCandidate {
                    import_id: HISTORY_CANDIDATE.to_owned(),
                    sensor_id: HISTORY_CANDIDATE.to_owned(),
                    capture_end_ns: TimestampNs(0),
                    byte_size: physical_overhead,
                    object_digests: Vec::new(),
                    is_derived_proxy: false,
                    held_by: vec!["retention:canonical-replay-inputs".to_owned()],
                    active_obligation_ids: Vec::new(),
                    active_event_ids: Vec::new(),
                });
            }
        }
        Ok(candidates)
    }

    /// Retire indexed footage with a durable exact intent in each target's canonical
    /// commit. A committed prefix survives a later chunk failure with its original scope.
    pub(super) fn commit_retention_deletions(
        &mut self,
        batch: &RetentionEvictionBatch,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<u64, DaemonError> {
        if self.retention_reopen_required {
            return Err(CombinerError::SinkFailure(
                "retention commit outcome is indeterminate; reopen storage before retry".to_owned(),
            )
            .into());
        }
        let evicted: BTreeSet<_> = batch
            .tombstones
            .iter()
            .map(|tomb| tomb.import_id.as_str())
            .collect();
        let retained: BTreeSet<_> = self
            .candidates
            .iter()
            .filter(|(id, _)| !evicted.contains(id.as_str()))
            .flat_map(|(_, candidate)| candidate.object_digests.iter().copied())
            .collect();
        let snapshot = self.projection.snapshot_latest();
        let targets: BTreeSet<_> = batch
            .tombstones
            .iter()
            .filter_map(|tomb| self.candidate_roots.get(&tomb.import_id))
            .map(|root| root.media_digest)
            .filter(|digest| {
                !retained.contains(digest) && snapshot.get_footage_import(digest).is_some()
            })
            .collect();
        let targets: Vec<_> = targets.into_iter().collect();
        let intents = self.prepare_retention_intents(batch, &targets)?;
        for chunk in intents.chunks(256) {
            self.commit_retention_intent_chunk(chunk, cx, tree)?;
        }
        Ok(self.projection.head_anchor().commit_sequence)
    }

    fn commit_retention_intent_chunk(
        &mut self,
        chunk: &[(ContentDigest, RetentionIntent, Vec<u8>)],
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<(), DaemonError> {
        if chunk.is_empty() || chunk.len() > 256 {
            return Err(CombinerError::InvalidProposal(
                "retention chunk must contain 1..=256 targets",
            )
            .into());
        }
        let mut objects = Vec::with_capacity(chunk.len() * 2);
        let mut deltas = Vec::with_capacity(chunk.len());
        for (intent_digest, intent, intent_bytes) in chunk {
            let bytes = ProjectionRecordPayload::DeletionTombstone(DeletionTombstonePayload {
                target: DeletionTarget::FootageImport(intent.source),
            })
            .encode_bytes()?;
            let payload_digest = ContentDigest::sha256(&bytes);
            let object_id = ObjectId::parse(format!(
                "{RETENTION_INTENT_PREFIX}{}",
                intent_digest.to_text()
            ))?;
            if self.next_object_generation(&object_id)?.0.is_some() {
                return Err(CombinerError::InvalidProposal(
                    "retention intent is already committed; resume its exact scope",
                )
                .into());
            }
            objects.push(OwnedPackObject::with_digest(
                PACK_KIND_METADATA,
                0,
                bytes,
                payload_digest,
            ));
            objects.push(OwnedPackObject::with_digest(
                PACK_KIND_METADATA,
                0,
                intent_bytes.clone(),
                *intent_digest,
            ));
            deltas.push(EvidenceDelta {
                delta_id: format!("delta:retention-delete:v2:{}", intent_digest.to_text()),
                family: FAMILY_DELETION_TOMBSTONE.to_owned(),
                object_id,
                prior_generation: None,
                new_generation: 1,
                validity: CaptureInterval::new(intent.evaluated_at, intent.evaluated_at)?,
                plane: Plane::Authority,
                payload_digest,
                witness_digest: Some(*intent_digest),
                operation_id: None,
            });
        }
        let mut request = CanonicalEncoder::new();
        request.text("fss.daemon.retention-delete-request.v2");
        for delta in &deltas {
            request.text(&delta.delta_id);
            request.digest(delta.payload_digest);
        }
        let request_digest = ContentDigest::sha256(&request.finish_checked()?);
        let result = self.combiner.submit_with_authority(
            cx,
            tree,
            CommitProposal {
                request_digest,
                sensor_scope: "retention:delete".to_owned(),
                objects,
                deltas,
                batch_id_prefix: "retention-delete".to_owned(),
            },
        );
        self.accept_retention_intent_result(chunk, result)
    }

    /// The receipt boundary is separate from staging so crash tests can lose an already
    /// durable acknowledgement without inventing new canonical authority.
    fn accept_retention_intent_result(
        &mut self,
        chunk: &[(ContentDigest, RetentionIntent, Vec<u8>)],
        result: Result<fss_projection_store::CoalescedCommitReceipt, CombinerError>,
    ) -> Result<(), DaemonError> {
        if let Err(error) = result {
            if !retention_definitely_precommit(&error) {
                // Projection publication or the receipt may have failed after durable
                // authority. No further deletion/replanning is permitted until replay.
                self.retention_reopen_required = true;
            }
            return Err(error.into());
        }
        // Record acknowledged intent before any fallible generation-cache maintenance.
        for (digest, intent, _) in chunk {
            self.retention_intents.insert(*digest, intent.clone());
        }
        for (digest, _, _) in chunk {
            let id = ObjectId::parse(format!("{RETENTION_INTENT_PREFIX}{}", digest.to_text()))?;
            self.record_object_generation(id, 1)?;
        }
        Ok(())
    }
}

fn retention_definitely_precommit(error: &CombinerError) -> bool {
    matches!(
        error,
        CombinerError::InvalidConfig(_)
            | CombinerError::InvalidProposal(_)
            | CombinerError::QueueFull { .. }
            | CombinerError::DuplicateObjectInProposal { .. }
            | CombinerError::GenerationConflict { .. }
            | CombinerError::Cancelled
            | CombinerError::Shutdown
    )
}
