#![forbid(unsafe_code)]
//! Anchor-pinned snapshot compilation from a committed [`super::DeploymentHistory`] prefix.

use std::collections::{BTreeMap, BTreeSet};

use fss_core::{CanonicalDecode, ContentDigest, EventHypothesis, EventState, TimestampNs};
use fss_object::ObjectManifest;
use fss_projection_store::{PROJECTION_PAYLOAD_MAGIC, ProjectionRecordPayload};

use super::coverage::{self, MAX_COVERAGE_CAPSULE_READS, RetainedCoverage, RetainedSourceCoverage};
use super::historical_health;
use super::reader::{DeploymentHistory, Reader};
use super::types::{
    DeploymentReadError, DeploymentSnapshot, HistoryPosition, MAX_DEPLOYMENT_EVENTS, RetainedEvent,
    RetainedObserverOutcomes, corrupt,
};
use crate::MockModelResult;
use crate::ingest::calibration_adoption::{AdoptionError, retained_adoptions_from_batches};
use crate::ingest::recorded_coverage::CoverageRecord;
use crate::ingest::source_coverage::{SourceCoverageRecord, verify_retained_coverage};
use crate::reference_deployment::{
    FAMILY_COVERAGE_WITNESS, FAMILY_EVENT_REVISION, FAMILY_FILE_IMPORT_MANIFEST,
    FAMILY_SENSOR_CAPSULE,
};

fn verify_native_sample(
    id: &fss_core::ObjectId,
    validity: fss_core::CaptureInterval,
    plane: fss_core::Plane,
    record: &fss_projection_store::CoverageWitnessPayload,
) -> Result<(), DeploymentReadError> {
    let expected =
        crate::retained_source::native::coverage_object_id(&record.sensor_id, &record.zone_id)
            .map_err(|_| corrupt("invalid native coverage identity"))?;
    if id != &expected || validity != record.window || plane != fss_core::Plane::Authority {
        return Err(corrupt(
            "native coverage identity, window or plane mismatch",
        ));
    }
    Ok(())
}

fn coverage_retraction(
    target: fss_projection_store::DeletionTarget,
) -> Result<Option<fss_core::ObjectId>, DeploymentReadError> {
    use fss_projection_store::DeletionTarget;
    match target {
        DeletionTarget::Object(id) => Ok(Some(id)),
        DeletionTarget::Coverage { sensor_id, zone_id } => {
            crate::retained_source::native::coverage_object_id(&sensor_id, &zone_id)
                .map(Some)
                .map_err(|_| corrupt("invalid native coverage retraction"))
        }
        DeletionTarget::Event(_) | DeletionTarget::FootageImport(_) => Ok(None),
    }
}

/// The verified journal prefixes of a single receipt observation. This
/// process-local comparison witness grants no disclosure or effect authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReceiptJournalPin {
    layout: ContentDigest,
    position: HistoryPosition,
    primary: (fss_core::LedgerAnchor, ContentDigest, ContentDigest),
    standing: Option<(u64, ContentDigest)>,
}

impl DeploymentHistory {
    /// Observe the current receipts only if all previously observed journal
    /// prefixes survive. Compare each chain at its own prior boundary. A new
    /// standing notification need not share the ledger's commit sequence.
    pub fn receipt_snapshot(
        &self,
        previous: Option<&ReceiptJournalPin>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<(DeploymentSnapshot, ReceiptJournalPin), DeploymentReadError> {
        if cancelled() {
            return Err(corrupt("retained read authority cancelled"));
        }
        if let Some(prior) = previous
            && (self.layout_digest != prior.layout
                || self.primary_roots_at(prior.position).as_ref() != Some(&prior.primary))
        {
            return Err(DeploymentReadError::NotCommitted {
                reason: "the last verified deployment journal prefix is no longer present".into(),
            });
        }
        let position = self.head();
        let primary = self
            .primary_roots_at(position)
            .ok_or_else(|| corrupt("missing journal head"))?;
        let snapshot =
            self.snapshot_checked(position, cancelled, previous.and_then(|pin| pin.standing))?;
        let pin = ReceiptJournalPin {
            layout: self.layout_digest,
            position,
            primary,
            standing: self.standing.prefix(),
        };
        Ok((snapshot, pin))
    }

    /// A native mask commit can outlive the observer sidecar update. Apply
    /// that withdrawal even before the daemon restarts. Consult the full
    /// verified history only to restrict disclosure of the selected prefix.
    fn withhold_before_mask_changes(
        &self,
        records: &[fss_core::semantic_observer::ObserverOutcomeRecord],
        withheld: &mut BTreeSet<u64>,
        reader: &Reader<'_>,
    ) -> Result<(), DeploymentReadError> {
        use crate::ingest::privacy_mask::mask_object_id;
        let mut by_mask = BTreeMap::new();
        for record in records {
            if record.kind.carries_redactable_detail() && !withheld.contains(&record.record_seq) {
                let object = mask_object_id(&record.sensor_id)
                    .map_err(|_| corrupt("invalid observer mask identity"))?;
                let (affected, _, _) = by_mask.entry(object).or_insert((Vec::new(), None, 0));
                affected.push(record);
            }
        }
        if by_mask.is_empty() {
            return Ok(());
        }
        for batch in &self.batches {
            reader
                .admit()
                .map_err(|_| corrupt("retained read authority cancelled"))?;
            for delta in &batch.deltas {
                let Some((_, previous, changed_at)) = by_mask.get_mut(&delta.object_id) else {
                    continue;
                };
                if delta.family != fss_projection_store::FAMILY_PRIVACY_MASK_POLICY
                    || delta.plane != fss_core::Plane::Authority
                {
                    return Err(corrupt("invalid observer mask authority"));
                }
                // The canonical payload excludes the declaration generation.
                // Repeating a policy preserves the original boundary. Changing
                // it and later restoring it must never revive old detail.
                if *previous != Some(delta.payload_digest) {
                    *previous = Some(delta.payload_digest);
                    *changed_at = batch.new_anchor.commit_sequence;
                }
            }
        }
        for (affected, _, changed_at) in by_mask.into_values() {
            for record in affected {
                if record.anchor_commit_sequence < changed_at {
                    withheld.insert(record.record_seq);
                }
            }
        }
        Ok(())
    }

    /// Compiles the snapshot of one committed `position` from the records inside it.
    ///
    /// The selected prefix supplies the facts and counts. Later deletions and mask changes
    /// in the opened history may restrict disclosure. Reopen after authority changes.
    /// A position that is not a committed prefix is
    /// [`DeploymentReadError::NotCommitted`].
    pub fn snapshot_at(
        &self,
        position: HistoryPosition,
    ) -> Result<DeploymentSnapshot, DeploymentReadError> {
        self.snapshot_at_cancellable(position, &|| false)
    }

    /// Compiles one committed snapshot while admitting every bounded payload read through
    /// the request's cancellation probe. No successful partial snapshot is returned after
    /// cancellation; an already-running bounded host read cannot be preempted.
    pub fn snapshot_at_cancellable(
        &self,
        position: HistoryPosition,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<DeploymentSnapshot, DeploymentReadError> {
        self.snapshot_checked(position, cancelled, None)
    }

    fn snapshot_checked(
        &self,
        position: HistoryPosition,
        cancelled: &dyn Fn() -> bool,
        standing_prefix: Option<(u64, ContentDigest)>,
    ) -> Result<DeploymentSnapshot, DeploymentReadError> {
        if cancelled() {
            if let Some(budget) = &self.metadata_budget {
                budget.fail();
            }
            return Err(corrupt("retained read authority cancelled"));
        }
        let not_committed = || DeploymentReadError::NotCommitted {
            reason: format!(
                "commit {} with {} effect record(s) is not a committed prefix of this deployment",
                position.commit_sequence,
                position
                    .effect_records
                    .map_or_else(|| "no".to_owned(), |count| count.to_string())
            ),
        };
        let batch_count = self
            .ledger_prefix(position.commit_sequence)
            .ok_or_else(not_committed)?;
        let effect_count = self
            .effect_prefix(position.effect_records)
            .ok_or_else(not_committed)?;
        let (anchor, ledger_root, effect_journal_root) =
            self.roots_at(position).ok_or_else(not_committed)?;
        let batches = self.batches.get(..batch_count).ok_or_else(not_committed)?;
        let ledger_len = batch_count
            .checked_sub(1)
            .and_then(|last| self.ledger_positions.get(last))
            .map_or(0, |committed| committed.prefix_len);

        let mut reader = Reader {
            files_read: 2,
            bytes_read: self.layout_bytes + ledger_len,
            budget: self.metadata_budget.clone(),
            cancelled: Some(cancelled),
            pack_catalog: self.pack_catalog.as_ref(),
        };
        let (effect_journal_digest, mut obligations, mut operations) = match effect_count {
            None => (ContentDigest::sha256(&[]), Vec::new(), Vec::new()),
            Some(count) => {
                let records = self.effect_records.get(..count).ok_or_else(not_committed)?;
                let prefix_len: u64 = records
                    .iter()
                    .map(fss_ledger::JournalRecord::framed_len)
                    .sum();
                let prefix = usize::try_from(prefix_len)
                    .ok()
                    .and_then(|len| self.effect_bytes.as_ref()?.get(..len))
                    .ok_or_else(not_committed)?;
                let journal = crate::durable_effect::replay_records(records).map_err(|error| {
                    corrupt(format!("durable effect journal replay failed: {error}"))
                })?;
                reader.files_read += 1;
                reader.bytes_read += prefix_len;
                (
                    ContentDigest::sha256(prefix),
                    journal.obligations().cloned().collect(),
                    journal.operations().cloned().collect(),
                )
            }
        };

        // No standing record carries a cross-journal commit coordinate. In particular,
        // never project today's verification onto a historical, possibly pending send.
        if position != self.head()
            && matches!(self.standing, super::standing::Standing::Verified { .. })
        {
            return Err(DeploymentReadError::NotCommitted {
                reason: "standing history is only pinned at the current head, resnapshot"
                    .to_owned(),
            });
        }
        self.standing.merge(&mut operations, &mut obligations)?;
        let effect_journal_digest = self.standing.bind(effect_journal_digest);
        let mut family_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut completed_imports = Vec::new();
        let mut legacy_timing = coverage::LegacyImportTiming::default();
        let mut latest_evidence_time = TimestampNs::ZERO;
        // object id -> (generation -> (payload root, witnessed revision digest, commit sequence))
        let mut event_deltas: BTreeMap<String, BTreeMap<u64, (ContentDigest, ContentDigest, u64)>> =
            BTreeMap::new();
        let mut coverage_deltas = Vec::new();
        let mut capsule_deltas: Vec<(ContentDigest, TimestampNs)> = Vec::new();
        let mut event_ledger_root = None;
        let mut evidence_ledger_root = None;
        let mut import_ledger_root = None;
        for (index, batch) in batches.iter().enumerate() {
            reader
                .admit()
                .map_err(|_| corrupt("retained read authority cancelled"))?;
            let record_root = self
                .ledger_positions
                .get(index)
                .map(|committed| committed.record_root)
                .ok_or_else(not_committed)?;
            if batch
                .deltas
                .iter()
                .any(|delta| delta.family == FAMILY_EVENT_REVISION)
            {
                event_ledger_root = Some(record_root);
            }
            if batch.deltas.iter().any(|delta| {
                delta.family == FAMILY_SENSOR_CAPSULE
                    || delta.family == FAMILY_COVERAGE_WITNESS
                    || delta.family == crate::discovery::retained_liveness::FAMILY_SENSOR_LIVENESS
            }) {
                evidence_ledger_root = Some(record_root);
            }
            if batch
                .deltas
                .iter()
                .any(|delta| delta.family == FAMILY_FILE_IMPORT_MANIFEST)
            {
                import_ledger_root = Some(record_root);
                legacy_timing.index(batch);
            }
            for delta in &batch.deltas {
                if delta.family == FAMILY_COVERAGE_WITNESS
                    || (self.has_native_packs()
                        && delta.family == crate::reference_deployment::FAMILY_DELETION_TOMBSTONE)
                {
                    coverage_deltas.push((delta, batch.new_anchor.commit_sequence));
                }
                if delta.family == FAMILY_SENSOR_CAPSULE {
                    capsule_deltas.push((delta.payload_digest, delta.validity.latest));
                }
                *family_counts.entry(delta.family.clone()).or_default() += 1;
                // Unbounded-horizon policy/configuration deltas (such as privacy mask policies
                // spanning `[0, i64::MAX]`) must not advance `latest_evidence_time` to year 2262.
                let unbounded_policy_horizon = TimestampNs(i128::from(i64::MAX));
                if delta.validity.latest < unbounded_policy_horizon
                    && delta.validity.latest > latest_evidence_time
                {
                    latest_evidence_time = delta.validity.latest;
                }
                if delta.family == FAMILY_FILE_IMPORT_MANIFEST {
                    completed_imports.push(delta.payload_digest);
                }
                if delta.family == FAMILY_EVENT_REVISION {
                    let witness = delta.witness_digest.ok_or_else(|| {
                        corrupt(format!(
                            "event_revision delta {} carries no revision witness",
                            delta.delta_id
                        ))
                    })?;
                    event_deltas
                        .entry(delta.object_id.as_str().to_owned())
                        .or_default()
                        .insert(
                            delta.new_generation,
                            (
                                delta.payload_digest,
                                witness,
                                batch.new_anchor.commit_sequence,
                            ),
                        );
                }
            }
        }

        let limits = &self.limits;
        if event_deltas.len() > limits.max_events.min(MAX_DEPLOYMENT_EVENTS) {
            return Err(DeploymentReadError::Unreadable {
                reason: format!(
                    "complete event catalogue has {} events, above the read bound {}",
                    event_deltas.len(),
                    limits.max_events.min(MAX_DEPLOYMENT_EVENTS)
                ),
            });
        }
        let objects = &self.objects;
        // Deletion records are read from the whole committed history: bytes a later deletion
        // removed are `deleted` at every position, never read back as corrupt or missing.
        let deletions = if crate::deletion::has_records(&self.batches) {
            let read = |digest| reader.read_object(objects, digest, limits.max_object_bytes);
            if self.pack_catalog.is_some() {
                if let Some(migration) = &self.migration {
                    crate::deletion::DeletionIndex::from_native_batches_with_migration(
                        &self.batches,
                        migration,
                        read,
                        || {
                            if cancelled() {
                                Err(corrupt("retained read authority cancelled"))
                            } else {
                                Ok(())
                            }
                        },
                    )?
                } else {
                    crate::deletion::DeletionIndex::from_native_batches(&self.batches, read)?
                }
            } else {
                crate::deletion::DeletionIndex::from_batches(&self.batches, read)?
            }
        } else {
            crate::deletion::DeletionIndex::default()
        };
        let mut events = Vec::new();
        for (object_id, generations) in &event_deltas {
            if generations.len() > limits.max_revisions_per_event {
                return Err(corrupt(format!(
                    "{object_id} has {} committed revisions, above the read bound {}",
                    generations.len(),
                    limits.max_revisions_per_event
                )));
            }
            let mut revisions = Vec::new();
            let mut latest = None;
            let (bytes_before, reads_before) = (reader.bytes_read, reader.files_read);
            for (generation, (root_digest, witness, sequence)) in generations {
                let raw_root =
                    reader.read_object(objects, *root_digest, limits.max_object_bytes)?;
                if raw_root.starts_with(&PROJECTION_PAYLOAD_MAGIC) {
                    let payload =
                        ProjectionRecordPayload::decode_bytes(&raw_root).map_err(|error| {
                            corrupt(format!("{object_id}: v2 projection payload: {error}"))
                        })?;
                    let ProjectionRecordPayload::EventRevision(ev_rev) = payload else {
                        return Err(corrupt(format!(
                            "{object_id}: expected event_revision projection payload"
                        )));
                    };
                    if ev_rev.revision != *generation {
                        return Err(corrupt(format!(
                            "{object_id}: v2 revision {} does not match committed generation {generation}",
                            ev_rev.revision
                        )));
                    }
                    // FSPP is an index, not an EventHypothesis. Native storage retains the
                    // complete domain-separated revision; migrated roots may still name a
                    // canonical payload or an ObjectManifest. Read that exact custody rather
                    // than inventing probability, uncertainty, evidence or model receipts.
                    let source =
                        reader.read_object(objects, ev_rev.event_root, limits.max_object_bytes)?;
                    let revision = if let Ok(event) = EventHypothesis::from_revision_bytes(&source)
                    {
                        event
                    } else if let Ok(event) = EventHypothesis::from_canonical_bytes(&source) {
                        event
                    } else {
                        let manifest =
                            ObjectManifest::from_canonical_bytes(&source).map_err(|error| {
                                corrupt(format!("{object_id}: native event root: {error}"))
                            })?;
                        let payload = manifest
                            .metadata_digest()
                            .or_else(|| manifest.children().first().copied())
                            .ok_or_else(|| {
                                corrupt(format!("{object_id}: event root names no payload"))
                            })?;
                        EventHypothesis::from_canonical_bytes(&reader.read_object(
                            objects,
                            payload,
                            limits.max_object_bytes,
                        )?)
                        .map_err(|error| {
                            corrupt(format!("{object_id}: native event revision: {error}"))
                        })?
                    };
                    revision.validate().map_err(|error| {
                        corrupt(format!(
                            "{object_id}: invalid native event revision: {error}"
                        ))
                    })?;
                    let mut zones = revision.zone_ids.clone();
                    zones.sort();
                    zones.dedup();
                    let mut indexed_zones = ev_rev.zones.clone();
                    indexed_zones.sort();
                    indexed_zones.dedup();
                    if revision.revision_digest() != *witness
                        || revision.revision != *generation
                        || revision.event_id != ev_rev.event_id
                        || revision.state != ev_rev.state
                        || revision.kind != ev_rev.kind
                        || revision.interval != ev_rev.interval
                        || revision.supersedes != ev_rev.supersedes
                        || zones != indexed_zones
                        || (revision.state == EventState::Corroborated && !ev_rev.corroborated)
                        || (ev_rev.corroborated
                            && !matches!(
                                revision.state,
                                EventState::Corroborated
                                    | EventState::Adjudicated
                                    | EventState::AlertDelivered
                                    | EventState::Resolved
                            ))
                    {
                        return Err(corrupt(format!(
                            "{object_id}: native event source differs from its committed summary or witness"
                        )));
                    }
                    latest = Some((ev_rev.event_root, *witness, *sequence));
                    revisions.push(revision);
                    continue;
                }
                let manifest = ObjectManifest::from_canonical_bytes(&raw_root)
                    .map_err(|error| corrupt(format!("{object_id}: manifest: {error}")))?;
                let payload = manifest
                    .metadata_digest()
                    .or_else(|| manifest.children().first().copied())
                    .ok_or_else(|| {
                        corrupt(format!("{object_id}: event manifest names no payload"))
                    })?;
                let revision = EventHypothesis::from_canonical_bytes(&reader.read_object(
                    objects,
                    payload,
                    limits.max_object_bytes,
                )?)
                .map_err(|error| corrupt(format!("{object_id}: event revision: {error}")))?;
                if revision.revision != *generation || revision.revision_digest() != *witness {
                    return Err(corrupt(format!(
                        "{object_id}: revision {generation} does not match its committed witness"
                    )));
                }
                latest = Some((*root_digest, *witness, *sequence));
                revisions.push(revision);
            }
            let (Some(event), Some((event_root, revision_digest, committed_sequence))) =
                (revisions.last().cloned(), latest)
            else {
                continue;
            };
            let tamper = fss_core::event::compute_sensor_tamper_status(revisions.iter(), None);
            events.push(RetainedEvent {
                event,
                revisions,
                event_root,
                revision_digest,
                committed_sequence,
                tamper,
                object_bytes: reader.bytes_read - bytes_before,
                object_reads: reader.files_read - reads_before,
            });
        }
        events.sort_by(|left, right| left.event.event_id.cmp(&right.event.event_id));

        let mut coverage = Vec::with_capacity(coverage_deltas.len());
        let mut source_records = Vec::new();
        let mut coverage_privacy_checks = 0;
        // Authority is evaluated at this requested prefix, not the later deployment head.
        // Every adoption and withdrawal receipt is verified before any old coverage is reused;
        // missing or damaged custody must never be interpreted as no invalidation.
        let mut calibration_read_error = None;
        let adoptions = retained_adoptions_from_batches(batches, |digest, maximum| {
            reader
                .read_object(objects, digest, maximum.min(limits.max_object_bytes))
                .map_err(|error| {
                    calibration_read_error = Some(error);
                    AdoptionError::InvalidRecord("calibration authority custody is unavailable")
                })
        })
        .map_err(|error| {
            calibration_read_error.unwrap_or_else(|| {
                corrupt(format!(
                    "calibration authority at requested prefix: {error}"
                ))
            })
        })?;
        let invalidated_calibrations = coverage::InvalidatedCalibrations::from_adoptions(adoptions);
        let mut native_coverage = BTreeMap::new();
        for (delta, committed_sequence) in coverage_deltas {
            let digest = delta.payload_digest;
            // Preserve delta order even for a write and a retraction within
            // one batch. A reference plan needs its verified deletion proof.
            if delta.family == crate::reference_deployment::FAMILY_DELETION_TOMBSTONE {
                if native_coverage.is_empty() {
                    continue;
                }
                let target = if let Some(target) = deletions.native_projection_tombstone(delta) {
                    target
                } else {
                    if deletions.object(digest).is_some() {
                        return Err(corrupt("coverage retraction authority is unavailable"));
                    }
                    let bytes = reader.read_object(objects, digest, limits.max_object_bytes)?;
                    let Ok(ProjectionRecordPayload::DeletionTombstone(tombstone)) =
                        ProjectionRecordPayload::decode_bytes(&bytes)
                    else {
                        return Err(corrupt("invalid coverage retraction authority"));
                    };
                    tombstone.target
                };
                if let Some(id) = coverage_retraction(target)? {
                    native_coverage.remove(&id);
                }
                continue;
            }
            // A deleted or superseded revision must never unmask an older
            // observation for the same object, even on a historical read.
            let prior = native_coverage.remove(&delta.object_id);
            if deletions.object(digest).is_some() {
                continue;
            }
            let bytes = reader.read_object(objects, digest, limits.max_object_bytes)?;
            if bytes.starts_with(&PROJECTION_PAYLOAD_MAGIC) {
                let payload = ProjectionRecordPayload::decode_bytes(&bytes).map_err(|error| {
                    corrupt(format!("v2 coverage projection payload {digest}: {error}"))
                })?;
                let ProjectionRecordPayload::CoverageWitness(record) = payload else {
                    return Err(corrupt(format!(
                        "v2 coverage delta {digest} carries non-coverage projection payload"
                    )));
                };
                if self.has_native_packs() && delta.object_id.as_str().starts_with("obj:coverage:")
                {
                    verify_native_sample(&delta.object_id, delta.validity, delta.plane, &record)?;
                    native_coverage.insert(
                        delta.object_id.clone(),
                        coverage::NativeCoverage::advance(
                            prior,
                            record,
                            digest,
                            committed_sequence,
                            delta.witness_digest.is_some(),
                        ),
                    );
                }
                continue;
            }
            if SourceCoverageRecord::is_source_record(&bytes) {
                let record = SourceCoverageRecord::from_bytes(&bytes, digest).map_err(|error| {
                    corrupt(format!("source coverage record {digest}: {error}"))
                })?;
                source_records.push((record, digest, committed_sequence));
                continue;
            }
            let record = CoverageRecord::from_bytes(&bytes, digest)
                .map_err(|error| corrupt(format!("coverage record {digest}: {error}")))?;
            // A migrated watch keeps the original V1 analysis anchor. Only
            // its exact publication inside the verified prefix can use the
            // reference state root. Native successors use native anchors.
            let migrated = self.verified_migration_basis().is_some_and(|basis| {
                committed_sequence <= basis.migrated_through() && basis.admits_delta(delta)
            });
            if migrated
                && (record.basis.commit_sequence >= committed_sequence
                    || delta.plane != fss_core::Plane::Authority
                    || delta.object_id
                        != record
                            .object_id()
                            .map_err(|_| corrupt("invalid migrated coverage identity"))?
                    || delta.validity != record.analysed)
            {
                return Err(corrupt(
                    "migrated watch differs from its coverage publication",
                ));
            }
            let privacy = coverage::privacy_at_basis(
                &record,
                batches,
                &mut coverage_privacy_checks,
                migrated,
                &reader,
            )?;
            let movie_timing_unverified =
                legacy_timing.unverified(&record, &deletions, |metadata| {
                    reader.read_object(
                        objects,
                        metadata,
                        limits
                            .max_object_bytes
                            .min(crate::ingest::retained::MAX_RETAINED_MANIFEST_BYTES),
                    )
                })?;
            coverage.push(RetainedCoverage {
                movie_timing_unverified,
                calibration_invalidation: invalidated_calibrations.for_record(&record),
                record,
                payload_digest: digest,
                committed_sequence,
                privacy_policy_digest: privacy.map(|(digest, _)| digest),
                privacy_generation: privacy.map(|(_, generation)| generation),
            });
        }
        // The hydrated results of each rejected event's model receipts (fss-f8jls): the shared
        // rule requires them to analyse every frame of the record. A receipt that is deleted,
        // unreadable or not a mock model result stays unhydrated, so the rule refuses the
        // certification; it never fails the ordinary read. Metadata-only queries deliberately
        // skip this optional hydration: these are untyped event-supplied digests and can alias
        // raw source payloads. No analysis is therefore offered to the absence rule in that
        // mode, preserving unknown absence without silently acquiring media-read authority.
        let mut event_analyses: BTreeMap<String, Vec<MockModelResult>> = BTreeMap::new();
        if self.metadata_budget.is_none() && !source_records.is_empty() {
            for retained in &events {
                if retained.event.state != EventState::Rejected {
                    continue;
                }
                let mut hydrated = Vec::new();
                for receipt in &retained.event.model_receipts {
                    if deletions.object(*receipt).is_some() {
                        continue;
                    }
                    if let Ok(bytes) =
                        reader.read_object(objects, *receipt, limits.max_object_bytes)
                        && let Ok(result) = MockModelResult::from_retained_bytes(&bytes, *receipt)
                    {
                        hydrated.push(result);
                    }
                }
                event_analyses.insert(retained.event.event_id.as_str().to_owned(), hydrated);
            }
        }
        let analyses_of = |event: &EventHypothesis| -> &[MockModelResult] {
            event_analyses
                .get(event.event_id.as_str())
                .map_or(&[], Vec::as_slice)
        };
        // A stored witness certifies a rejected event's absence only under the shared rule
        // (fss-tch7u), evaluated against exactly this position's committed history.
        let mut retained_absences = BTreeMap::new();
        for retained in &events {
            for (record, _, _) in &source_records {
                if let Ok(absence) = verify_retained_coverage(
                    record,
                    Some(&retained.event),
                    analyses_of(&retained.event),
                    batches,
                    &anchor,
                ) {
                    retained_absences
                        .entry(retained.event.event_id.as_str().to_owned())
                        .or_insert(absence);
                }
            }
        }
        let source_coverage = source_records
            .into_iter()
            .map(|(record, payload_digest, committed_sequence)| {
                let citing = events.iter().find(|retained| {
                    retained.event.state == EventState::Rejected
                        && retained
                            .event
                            .evidence
                            .iter()
                            .any(|edge| edge.digest == record.witness_object())
                });
                let verdict = verify_retained_coverage(
                    &record,
                    citing.map(|retained| &retained.event),
                    citing.map_or(&[], |retained| analyses_of(&retained.event)),
                    batches,
                    &anchor,
                );
                RetainedSourceCoverage {
                    record,
                    payload_digest,
                    committed_sequence,
                    verdict,
                }
            })
            .collect();
        // The newest evidence of each sensor, read only where it could postdate an analysis.
        let mut sensor_newest_evidence: BTreeMap<String, TimestampNs> = BTreeMap::new();
        let mut coverage_evidence_unattributed = false;
        if let Some(earliest) = coverage.iter().map(|c| c.record.analysed.latest).min() {
            let newer: Vec<ContentDigest> = capsule_deltas
                .iter()
                .filter(|(digest, latest)| {
                    *latest > earliest && deletions.object(*digest).is_none()
                })
                .map(|(digest, _)| *digest)
                .collect();
            if newer.len() > MAX_COVERAGE_CAPSULE_READS {
                coverage_evidence_unattributed = true;
            } else {
                for digest in newer {
                    let bytes = reader.read_object(objects, digest, limits.max_object_bytes)?;
                    let capsule = fss_core::SensorCapsule::from_canonical_bytes(&bytes)
                        .map_err(|error| corrupt(format!("sensor capsule {digest}: {error}")))?;
                    let entry = sensor_newest_evidence
                        .entry(capsule.sensor_id.as_str().to_owned())
                        .or_insert(capsule.capture.latest);
                    if capsule.capture.latest > *entry {
                        *entry = capsule.capture.latest;
                    }
                }
            }
        }
        let historical_health = historical_health::read_inventory(
            batches,
            &deletions,
            limits.max_object_bytes,
            |digest, max| reader.read_object(objects, digest, max),
        )?;

        // Canonical repair debt is independent of the effect journal. Use only this requested
        // ledger prefix, retaining its exact latest lifecycle state and rejecting conflicts
        // with the separately requested effect-journal prefix. Read no damaged source bytes.
        let obligations = super::canonical_obligations::read_and_merge(
            batches,
            obligations,
            limits.max_object_bytes,
            |digest, maximum| {
                if deletions.object(digest).is_some() {
                    return Err(DeploymentReadError::Unreadable {
                        reason: "canonical obligation payload was deleted; its lifecycle state is unavailable"
                            .to_owned(),
                    });
                }
                reader.read_object(objects, digest, maximum)
            },
        )?;

        let has_v2_fspp_liveness = batches.iter().any(|batch| {
            batch.deltas.iter().any(|delta| {
                delta.family == crate::discovery::retained_liveness::FAMILY_SENSOR_LIVENESS
                    && !delta
                        .object_id
                        .as_str()
                        .starts_with(crate::discovery::retained_liveness::LIVENESS_OBJECT_PREFIX)
            })
        });
        let sensor_liveness = if has_v2_fspp_liveness {
            Vec::new()
        } else {
            crate::discovery::retained_liveness::read_liveness_inventory(batches, |digest, max| {
                if deletions.object(digest).is_some() {
                    return Err(crate::discovery::retained_liveness::LivenessError::Corrupt);
                }
                reader
                    .read_object(objects, digest, max.min(limits.max_object_bytes))
                    .map_err(|_| crate::discovery::retained_liveness::LivenessError::Corrupt)
            })
            .map_err(|error| corrupt(format!("retained sensor liveness: {error}")))?
        };

        let (observer_records, observer_authorized_principals) = match &self.observer_outcomes {
            Some(ledger) => (
                ledger.records_up_to_commit(position.commit_sequence),
                ledger.authorized_principals.clone(),
            ),
            None => (Vec::new(), Vec::new()),
        };
        let observer_pending_crash_stage = self
            .observer_pending_stage
            .as_ref()
            .filter(|stage| {
                position.commit_sequence == self.head().commit_sequence
                    && !observer_records
                        .iter()
                        .any(|rec| rec.idempotency_key == stage.idempotency_key)
            })
            .cloned();
        let no_outcomes = observer_records.is_empty() && observer_pending_crash_stage.is_none();
        let observer_outcomes = if no_outcomes {
            None
        } else {
            // A later withdrawal limits disclosure without introducing future
            // records, gaps or counts into the selected historical snapshot.
            let mut withheld_detail = self
                .observer_outcomes
                .as_ref()
                .map(RetainedObserverOutcomes::privacy_withheld_sequences)
                .unwrap_or_default();
            withheld_detail.retain(|seq| {
                observer_records
                    .binary_search_by_key(seq, |r| r.record_seq)
                    .is_ok()
            });
            self.withhold_before_mask_changes(&observer_records, &mut withheld_detail, &reader)?;
            // A record may lack a frame edge or cite a shared object. Apply
            // the current withdrawal to its exact record digest even when
            // the selected history predates the tombstone. Bound this join
            // by the selected journal, not the number of historical plans.
            if !deletions.entries().is_empty() {
                let mut selected = BTreeMap::new();
                for record in &observer_records {
                    reader
                        .admit()
                        .map_err(|_| corrupt("retained read authority cancelled"))?;
                    if record.kind.carries_redactable_detail() {
                        selected.insert(record.record_digest().to_text(), record.record_seq);
                    }
                }
                for digest in deletions.observer_residuals() {
                    reader
                        .admit()
                        .map_err(|_| corrupt("retained read authority cancelled"))?;
                    if let Some(sequence) = selected.get(digest) {
                        withheld_detail.insert(*sequence);
                    }
                }
            }
            // Logical eviction of a frame can precede removal of its pack
            // and need not emit a separate observer marker. Read the native
            // owner's current log even for a cached historical position.
            if self.has_native_packs()
                && observer_records
                    .iter()
                    .any(|r| r.kind.carries_redactable_detail() && r.source_frame_digest.is_some())
            {
                let roots = objects.join("roots");
                reader
                    .admit()
                    .map_err(|_| corrupt("retained read authority cancelled"))?;
                if !std::fs::symlink_metadata(&roots).is_ok_and(|m| m.file_type().is_dir()) {
                    return Err(corrupt(
                        "observer source deletion directory is unverifiable",
                    ));
                }
                let bytes = reader
                    .read_file(
                        &roots.join("object-tombstones.fssr"),
                        limits.max_object_bytes,
                    )
                    .map_err(|_| corrupt("observer source deletion log is unreadable"))?
                    .ok_or_else(|| corrupt("observer source deletion log is absent"))?;
                let deleted = fss_pack::ObjectTombstoneLog::decode_readonly(&bytes)
                    .map_err(|_| corrupt("observer source deletion log is corrupt"))?;
                for record in &observer_records {
                    if let Some(source) = record.source_frame_digest
                        && source.algorithm() == fss_core::DigestAlgorithm::Sha256
                        && deleted.contains_key(&source.bytes())
                    {
                        withheld_detail.insert(record.record_seq);
                    }
                }
            }
            if observer_records
                .iter()
                .any(|r| r.kind.carries_redactable_detail())
            {
                self.revalidate_observer_outcomes(&mut reader)?;
            }
            Some(Box::new(RetainedObserverOutcomes {
                records: observer_records,
                authorized_principals: observer_authorized_principals,
                pending_crash_stage: observer_pending_crash_stage,
                withheld_detail,
            }))
        };

        let standing_coverage = self.standing.recheck(
            &self.root,
            &mut reader,
            self.limits.max_journal_bytes,
            standing_prefix,
        )?;
        reader
            .admit()
            .map_err(|_| corrupt("retained read authority cancelled"))?;
        Ok(DeploymentSnapshot {
            site_lineage: self.site_lineage.clone(),
            doctor_verdict: self.doctor_verdict,
            doctor_inspected: self.doctor_inspected,
            unrooted_spool: self.unrooted_spool,
            position,
            anchor,
            ledger_root,
            batch_count,
            event_ledger_root,
            evidence_ledger_root,
            import_ledger_root,
            ledger_tail_uncommitted: self.ledger_tail_uncommitted,
            family_counts,
            effect_journal_present: effect_count.is_some(),
            standing_coverage,
            effect_journal_digest,
            effect_journal_root,
            effect_tail_uncommitted: effect_count.is_some() && self.effect_tail_uncommitted,
            obligations,
            operations,
            events,
            historical_health,
            sensor_liveness,
            native_coverage: native_coverage.into_values().collect(),
            coverage,
            source_coverage,
            retained_absences,
            sensor_newest_evidence,
            coverage_evidence_unattributed,
            latest_evidence_time,
            completed_imports: completed_imports
                .into_iter()
                .filter(|digest| deletions.object(*digest).is_none())
                .collect(),
            deletions_committed: batches
                .iter()
                .flat_map(|batch| &batch.deltas)
                .filter(|delta| delta.family == crate::reference_deployment::FAMILY_DELETION_RECORD)
                .count(),
            deletions,
            observer_outcomes,
            files_read: reader.files_read,
            bytes_read: reader.bytes_read,
        })
    }
}

#[test]
fn native_coverage_binding_and_retraction_require_the_same_pair()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::retained_source::native::coverage_object_id;
    use fss_core::{CaptureInterval, Plane, SensorId};
    use fss_projection_store::{CoverageStatus, CoverageWitnessPayload, DeletionTarget};

    let sensor = SensorId::parse("sensor:door")?;
    let zone = "zone:entry";
    let window = CaptureInterval::new(TimestampNs(7), TimestampNs(9))?;
    let record = CoverageWitnessPayload {
        sensor_id: sensor.clone(),
        zone_id: zone.into(),
        window,
        status: CoverageStatus::NotObservable,
        active_gaps: 1,
        health_conflicts: 0,
    };
    let id = coverage_object_id(&sensor, zone)?;
    let other_sensor = coverage_object_id(&SensorId::parse("sensor:other")?, zone)?;
    let other_zone = coverage_object_id(&sensor, "zone:side")?;
    assert!(verify_native_sample(&id, window, Plane::Authority, &record).is_ok());
    for other in [&other_sensor, &other_zone] {
        assert!(verify_native_sample(other, window, Plane::Authority, &record).is_err());
    }
    let shifted = CaptureInterval::new(TimestampNs(7), TimestampNs(10))?;
    assert!(verify_native_sample(&id, shifted, Plane::Authority, &record).is_err());
    assert!(verify_native_sample(&id, window, Plane::Cognition, &record).is_err());
    for target in [
        DeletionTarget::Object(id.clone()),
        DeletionTarget::Coverage {
            sensor_id: sensor,
            zone_id: zone.to_owned(),
        },
    ] {
        assert_eq!(coverage_retraction(target).ok().flatten(), Some(id.clone()));
    }
    Ok(())
}
