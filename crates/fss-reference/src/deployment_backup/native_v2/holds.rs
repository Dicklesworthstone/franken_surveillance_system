#![forbid(unsafe_code)]
//! Verify the two writers of evidence_hold without changing either wire format.
//! A daemon pin is a projection payload in the event batch. An import hold
//! carries its own approval lineage and must occupy a singleton batch.

use std::collections::{BTreeMap, BTreeSet};

use fss_core::{
    ClockBasis, ContentDigest, EventId, EventState, EvidenceDelta, LedgerSnapshot, ObjectRevision,
    Plane,
};
use fss_pack::{MediaChunkView, PACK_KIND_MEDIA_CHUNK, PACK_KIND_METADATA, RootStatus};
use fss_projection_store::{
    EventRevisionPayload, EvidenceHoldPayload, FAMILY_EVENT_REVISION, FAMILY_EVIDENCE_HOLD,
    FAMILY_FOOTAGE_IMPORT, FootageImportPayload, ProjectionRecordPayload as Payload,
};

use super::{BackupError, NativeReplay, ReadIo, Result};
use crate::deletion::holds::{self, HOLD_OBJECT_PREFIX, HoldError, MAX_HOLD_RECORD_BYTES};
use crate::retained_source::native::matches_native_import;

const PREFIX: &str = "obj:retention-hold:";
const EVENT: &str = "daemon:event:";
const INVALID: BackupError = BackupError::Corrupt("hold_authority");
// The daemon's event release owner bounds its own canonical hold inventory here.
const MAX_TRANSITIONS: usize = 65_536;

struct Pin<'a> {
    row: EvidenceHoldPayload,
    delta: &'a EvidenceDelta,
}

struct Source<'a> {
    first_sequence: u64,
    latest: &'a EvidenceDelta,
    import: FootageImportPayload,
    roots_live: bool,
}

fn release_identity(delta: &EvidenceDelta) -> bool {
    delta
        .operation_id
        .as_ref()
        .and_then(|id| id.as_str().strip_prefix("op:event-hold-release:"))
        .and_then(|s| ContentDigest::parse(s).ok())
        .is_some_and(|d| d.bytes() != [0; 32])
}

fn check_identity(
    row: &EvidenceHoldPayload,
    delta: &EvidenceDelta,
    prior: Option<&Pin<'_>>,
) -> Result<()> {
    let id = ContentDigest::sha256(row.hold_id.as_bytes()).to_text();
    if row.hold_id.is_empty()
        || row.hold_id.len() > 256
        || row.hold_id.chars().any(char::is_control)
        || delta.family != FAMILY_EVIDENCE_HOLD
        || delta.plane != Plane::Authority
        || delta.object_id.as_str() != format!("{PREFIX}{id}")
        || delta.delta_id != format!("delta:retention-hold:{id}:{}", delta.new_generation)
        || delta.witness_digest != Some(row.target_digest)
        || delta.prior_generation != prior.map(|p| p.delta.new_generation)
        || delta.new_generation
            != delta
                .prior_generation
                .unwrap_or(0)
                .checked_add(1)
                .ok_or(INVALID)?
        || delta.validity.earliest != delta.validity.latest
        || prior.is_some_and(|p| {
            p.row.target_digest != row.target_digest
                || p.row.scope != row.scope
                || p.row.active == row.active
        })
    {
        return Err(INVALID);
    }
    Ok(())
}

impl NativeReplay<'_> {
    fn live_source_root(
        &self,
        source: &EvidenceDelta,
        import: &FootageImportPayload,
        descriptor_bytes: u64,
    ) -> bool {
        let Some(root) = source
            .object_id
            .as_str()
            .strip_prefix("obj:footage:")
            .and_then(|name| self.catalog.get_root(name))
        else {
            return false;
        };
        matches!(root.status, RootStatus::Live)
            && root.record.kind == "media-gop-v2"
            && root.record.generation == 1
            && import.total_bytes.checked_add(descriptor_bytes)
                == Some(root.record.total_payload_bytes)
            && root.record.root_digest == import.import_id
            && root.record.metadata_digest == Some(source.payload_digest)
            && root.record.child_count == import.capsule_count
            && root.record.created_at_ns == import.capture_interval.latest
    }

    pub(super) fn verify_holds(
        &self,
        snapshot: &LedgerSnapshot,
        migration: Option<&crate::migration::VerifiedMigrationBasis>,
        max_object: usize,
        io: &ReadIo<'_>,
    ) -> Result<()> {
        let mut legacy = Vec::new();
        let mut native = 0usize;
        let mut targets = BTreeSet::new();
        for batch in &self.ledger.batches {
            io.check()?;
            for delta in &batch.deltas {
                if delta.object_id.as_str().starts_with(PREFIX)
                    || delta.delta_id.starts_with("delta:retention-hold:")
                {
                    native += 1;
                    targets.insert(delta.witness_digest.ok_or(INVALID)?);
                    if native > MAX_TRANSITIONS {
                        return Err(BackupError::Limit("daemon_hold_history"));
                    }
                } else if delta.family == FAMILY_EVIDENCE_HOLD
                    || delta.object_id.as_str().starts_with(HOLD_OBJECT_PREFIX)
                {
                    if batch.deltas.len() != 1 {
                        return Err(INVALID);
                    }
                    if legacy.len() >= holds::MAX_HOLDS * 2 {
                        return Err(BackupError::Limit("hold_history"));
                    }
                    legacy.push(batch);
                }
            }
        }
        let checked =
            holds::verify_retained_hold_history(snapshot, legacy, migration, io.cx(), |digest| {
                self.packs
                    .read_verified_object(
                        digest,
                        MAX_HOLD_RECORD_BYTES.min(max_object),
                        self.catalog,
                        migration,
                    )
                    .map_err(|_| HoldError::InvalidRecord)
            });
        io.check()?;
        let original = checked.map_err(|error| match error {
            HoldError::Cancelled => BackupError::Cancelled,
            HoldError::Limit => BackupError::Limit("hold_history"),
            _ => INVALID,
        })?;
        if native == 0 {
            return Ok(());
        }
        let mut remaining = self.limits.max_journal_bytes;
        let mut metadata =
            |digest, bound: usize| self.metadata(digest, bound.min(max_object), &mut remaining, io);
        let decode = |raw: &[u8]| Payload::decode_bytes(raw).map_err(|_| INVALID);
        let mut events = BTreeMap::<EventId, (u64, EventRevisionPayload)>::new();
        let mut media = BTreeMap::<ContentDigest, Source<'_>>::new();
        let mut pins = BTreeMap::<String, Pin<'_>>::new();
        for batch in &self.ledger.batches {
            io.check()?;
            let sequence = batch.new_anchor.commit_sequence;
            for delta in &batch.deltas {
                if delta.family == FAMILY_EVENT_REVISION
                    && delta.delta_id.starts_with("delta:event:")
                {
                    let Payload::EventRevision(event) = decode(&metadata(
                        delta.payload_digest,
                        self.limits.max_journal_bytes,
                    )?)?
                    else {
                        return Err(INVALID);
                    };
                    if delta.plane != Plane::Cognition
                        || delta.operation_id.is_some()
                        || delta.witness_digest != Some(event.event_root)
                        || delta.validity != event.interval
                        || delta.new_generation != event.revision
                        || !event.sensor_ids.windows(2).all(|pair| pair[0] < pair[1])
                    {
                        return Err(INVALID);
                    }
                    let raw = metadata(event.event_root, self.limits.max_journal_bytes)?;
                    Self::event_body(&event, &raw).map_err(|_| INVALID)?;
                    events.insert(event.event_id.clone(), (sequence, event));
                }
                if delta.family == FAMILY_FOOTAGE_IMPORT {
                    // The projection keys on the decoded import ID even if the
                    // witness or object name disagrees. Migrated raw objects
                    // outside this set do not carry native FSPP declarations.
                    let named = delta.witness_digest.is_some_and(|d| targets.contains(&d));
                    if !named
                        && self
                            .packs
                            .locations
                            .get(&delta.payload_digest)
                            .is_none_or(|l| l.object_kind != PACK_KIND_METADATA)
                    {
                        continue;
                    }
                    let raw = metadata(delta.payload_digest, self.limits.max_journal_bytes)?;
                    let Payload::FootageImport(import) = decode(&raw)? else {
                        return Err(INVALID);
                    };
                    if !named && !targets.contains(&import.import_id) {
                        continue;
                    }
                    if !matches_native_import(delta, &import) || delta.operation_id.is_some() {
                        return Err(INVALID);
                    }
                    // The same chunk can be committed again under a new GOP
                    // ordinal. Keep its original chronology and exact camera,
                    // clock and generation, but follow the selected revision.
                    let live = self.live_source_root(delta, &import, raw.len() as u64);
                    let source = media.entry(import.import_id).or_insert(Source {
                        first_sequence: sequence,
                        latest: delta,
                        import,
                        roots_live: live,
                    });
                    if source.latest.payload_digest != delta.payload_digest {
                        return Err(INVALID);
                    }
                    source.latest = delta;
                    source.roots_live &= live;
                }
            }
            for delta in &batch.deltas {
                if !delta.object_id.as_str().starts_with(PREFIX)
                    && !delta.delta_id.starts_with("delta:retention-hold:")
                {
                    continue;
                }
                let Payload::EvidenceHold(row) =
                    decode(&metadata(delta.payload_digest, MAX_HOLD_RECORD_BYTES)?)?
                else {
                    return Err(INVALID);
                };
                let prior = pins.get(&row.hold_id);
                check_identity(&row, delta, prior)?;
                if original.contains(&row.hold_id) {
                    return Err(INVALID);
                }
                let selected = media.get(&row.target_digest).ok_or(INVALID)?;
                let (source, import) = (selected.latest, &selected.import);
                if selected.first_sequence >= sequence {
                    return Err(INVALID);
                }
                if let Some(scope) = row.scope.strip_prefix(EVENT) {
                    let id = EventId::parse(scope).map_err(|_| INVALID)?;
                    let (published, event) = events.get(&id).ok_or(INVALID)?;
                    let key = ContentDigest::sha256(
                        format!("{scope}\0{}", row.target_digest.to_text()).as_bytes(),
                    );
                    if row.hold_id != format!("hold:event-gop:{}", key.to_text()) {
                        return Err(INVALID);
                    }
                    if row.active {
                        if *published != sequence
                            || event.sensor_ids.binary_search(&import.sensor_id).is_err()
                            || !event.corroborated
                            || event.state != EventState::Corroborated
                            || delta.operation_id.is_some()
                            || delta.validity.latest != event.interval.latest
                            || source.validity.latest < event.interval.earliest
                            || event.interval.latest < source.validity.earliest
                        {
                            return Err(INVALID);
                        }
                    } else if !event.state.is_terminal()
                        || !release_identity(delta)
                        || prior.is_none_or(|p| p.delta.validity != delta.validity)
                    {
                        return Err(INVALID);
                    }
                } else if row.scope != "daemon:media-gop"
                    || delta.operation_id.is_some()
                    || delta.validity.latest != source.validity.latest
                {
                    return Err(INVALID);
                }
                pins.insert(row.hold_id.clone(), Pin { row, delta });
            }
        }

        let mut admitted = BTreeSet::new();
        let mut budget = self.limits.max_total_bytes;
        for pin in pins.values() {
            io.check()?;
            if snapshot.objects.get(&pin.delta.object_id) != Some(&ObjectRevision::from(pin.delta))
            {
                return Err(INVALID);
            }
            let target = pin.row.target_digest;
            if !pin.row.active || !admitted.insert(target) {
                continue;
            }
            let selected = media.get(&target).ok_or(INVALID)?;
            let (source, import) = (selected.latest, &selected.import);
            if self.deleted.contains(&target)
                || !selected.roots_live
                || snapshot.objects.get(&source.object_id) != Some(&ObjectRevision::from(source))
                || self
                    .packs
                    .locations
                    .get(&target)
                    .is_none_or(|l| l.object_kind != PACK_KIND_MEDIA_CHUNK)
            {
                return Err(INVALID);
            }
            let max =
                usize::try_from(budget.min(self.limits.max_file_bytes)).map_err(|_| INVALID)?;
            let bytes = self
                .packs
                .read_verified_object(target, max, self.catalog, None)?;
            budget -= bytes.len() as u64;
            let chunk = MediaChunkView::parse(&bytes).map_err(|_| INVALID)?;
            if bytes.len() as u64 != import.total_bytes
                || chunk.clock_basis() != ClockBasis::HostMonotonic
                || chunk.stream_id() != import.stream_id.as_str()
                || chunk.frame_count() as u64 != import.capsule_count
                || chunk.window_start_ns() != source.validity.earliest
                || chunk.window_end_ns() != source.validity.latest
            {
                return Err(INVALID);
            }
        }
        io.check()
    }
}
