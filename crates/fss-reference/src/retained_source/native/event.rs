#![forbid(unsafe_code)]
//! Discover source frames from the current event's canonical daemon retention pins.
//! Pins identify candidate GOPs, not replacement evidence or synthetic SensorCapsules.

mod selection;

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use crate::agent_orient::RetainedEvent;
use fss_core::{
    ContentDigest, DigestAlgorithm, EventHypothesis, EventId, EvidenceDelta, ObjectRevision, Plane,
};
use fss_pack::{MediaChunkView, PACK_KIND_METADATA};
use fss_projection_store::{
    FAMILY_EVENT_REVISION, FAMILY_EVIDENCE_HOLD, PayloadResolver, ProjectionRecordPayload,
};

use super::{
    ImmutableRetainedSource, NativeRetainedImport, RecordedDecodeError, RetainedSource, authority,
    corrupt,
};
use selection::{cited_for_sensor, matches_cited_frame, validate_selection};

pub use selection::select_frames as select_event_frames;

// Matches the daemon writer's per-event GOP closure ceiling. Every candidate is charged
// to the same immutable owner's read allowance, including final custody verification.
const MAX_EVENT_PIN_ROOTS: usize = 256;
const EVENT_HOLD_SCOPE: &str = "daemon:event:";
// Full event revisions may exceed the FSPP summary limit. The owner's aggregate byte
// allowance still bounds this read and its final revalidation.
pub(super) const MAX_NATIVE_EVENT_BYTES: usize = 16 * 1024 * 1024;

/// One verified current native import and a bounded selection of its cited frames.
///
/// Frame digests can repeat in several concrete source positions. This binds those actual
/// source identities without claiming to recover a uniquely identified detector invocation.
/// The enclosing owner must pass final revalidate before derivatives can be released.
pub struct NativeEventSource<'owner, 'authority> {
    /// Ordinary native custody owner; its decoder applies the current privacy policy.
    pub source: NativeRetainedImport<'owner, 'authority>,
    /// Selected zero-based positions inside this exact import.
    pub frame_indices: Vec<usize>,
    /// Existing event wrapper/root/witness and active hold payload identities.
    pub proof_pointers: Vec<ContentDigest>,
}

/// One complete native event value and exact declaration at the pinned current cut.
pub(super) struct NativeEventAdmission<'owner> {
    pub(super) retained: &'owner RetainedEvent,
    pub(super) authority: Rc<authority::CurrentProjection>,
    pub(super) declaration: EvidenceDelta,
}

/// Select the producer of a retained revision. The caller must still verify all
/// source and hold pins before using it. Migrating a file event leaves it recorded.
#[must_use]
pub fn declares_native_event(
    owner: &ImmutableRetainedSource<'_>,
    retained: &RetainedEvent,
) -> bool {
    owner.ledger().batches().iter().any(|batch| {
        batch.new_anchor.commit_sequence == retained.committed_sequence
            && batch.deltas.iter().any(|delta| {
                delta.family == FAMILY_EVENT_REVISION
                    && delta.object_id.as_str().starts_with("obj:event:")
                    && delta.witness_digest == Some(retained.revision_digest)
            })
    })
}

/// Share native event custody between metadata explanation and source-frame hydration.
pub(super) fn admit_native_event<'owner>(
    owner: &'owner ImmutableRetainedSource<'_>,
    event_id: &EventId,
    revision: ContentDigest,
) -> Result<Option<NativeEventAdmission<'owner>>, RecordedDecodeError> {
    if revision.algorithm() != DigestAlgorithm::Sha256
        || revision.bytes() == [0; 32]
        || revision.is_laboratory()
    {
        return Err(RecordedDecodeError::InvalidReceipt);
    }
    owner.admit()?;
    let retained = owner
        .snapshot()
        .event(event_id)
        .ok_or(RecordedDecodeError::Unavailable)?;
    if retained.revision_digest != revision || retained.event.revision_digest() != revision {
        return Err(corrupt("native event revision differs from the requested witness").into());
    }
    // Native daemon publications use obj:event: and retain the FSPP event summary. Legacy
    // file events use object:event:; migration alone does not invent native source pins.
    if !declares_native_event(owner, retained) {
        return Ok(None);
    }
    if !owner.history.has_native_packs() {
        return Err(corrupt("native event declaration has no native pack custody").into());
    }
    // The opening snapshot proves the event's value at that instant. Enroll its complete
    // source object with this owner as well, so final custody rehashes detect mutation after
    // discovery or an encoding callback even when the ledger and FSPP summary are unchanged.
    // Native daemon events retain the canonical domain envelope directly; a manifest root
    // is a different source contract and must not be inferred for an obj:event declaration.
    if retained.event_root != revision {
        return Err(corrupt("native event root is not its canonical revision witness").into());
    }
    let event_bytes = owner.read_native_object(
        retained.event_root,
        PACK_KIND_METADATA,
        MAX_NATIVE_EVENT_BYTES,
    )?;
    let complete = EventHypothesis::from_revision_bytes(&event_bytes)?;
    if complete != retained.event || complete.revision_digest() != revision {
        return Err(
            corrupt("native event source differs from the complete witnessed revision").into(),
        );
    }
    let authority = Rc::new(authority::current_projection(owner)?);
    let summary = authority
        .snapshot
        .get_event(event_id)
        .ok_or_else(|| corrupt("native event is absent from the current projection"))?;
    let event = &retained.event;
    let zones: BTreeSet<_> = event.zone_ids.iter().cloned().collect();
    if summary.revision != event.revision
        || summary.state != event.state
        || summary.kind != event.kind
        || summary.interval != event.interval
        || summary.event_root != retained.event_root
        || summary.committed_sequence != retained.committed_sequence
        || summary.zones.iter().cloned().collect::<BTreeSet<_>>() != zones
        || summary.sensor_ids.is_empty()
    {
        return Err(corrupt("native event summary differs from its complete revision").into());
    }
    // The projection's revision_digest is the FSPP payload identity. The request names
    // the canonical EventHypothesis witness; those two identities must not be conflated.
    let event_delta = authority
        .event_declaration(summary.committed_sequence, summary.revision_digest)
        .ok_or_else(|| corrupt("native event has no exact canonical summary declaration"))?;
    if !event_delta.object_id.as_str().starts_with("obj:event:")
        || event_delta.plane != Plane::Cognition
        || event_delta.witness_digest != Some(revision)
        || event_delta.validity != event.interval
        || event_delta.new_generation != event.revision
        || event_delta.prior_generation != event.revision.checked_sub(1).filter(|prior| *prior > 0)
        || event_delta.operation_id.is_some()
        || authority.latest.get(&event_delta.object_id) != Some(&ObjectRevision::from(event_delta))
    {
        return Err(corrupt("native event is not its current witnessed object revision").into());
    }
    let declaration = event_delta.clone();
    Ok(Some(NativeEventAdmission {
        retained,
        authority,
        declaration,
    }))
}

/// Resolves the exact current event revision through active canonical daemon source pins.
///
/// An empty result means this revision has no native daemon event declaration, so an
/// existing file-import provenance path may be considered. Once declared native, missing,
/// released, deleted, corrupt, ambiguous or over-budget source custody is a refusal.
/// Explicit frame indices require exactly one matching import and may select only cited
/// frames inside the current event interval. Default selection gives each matching import
/// one frame before taking another, with a hard maximum of four output frames.
pub fn event_sources<'owner, 'authority>(
    owner: &'owner ImmutableRetainedSource<'authority>,
    event_id: &EventId,
    revision: ContentDigest,
    maximum_frames: usize,
    indices: &[usize],
) -> Result<Vec<NativeEventSource<'owner, 'authority>>, RecordedDecodeError> {
    validate_selection(maximum_frames, indices)?;
    let Some(admitted) = admit_native_event(owner, event_id, revision)? else {
        return Ok(Vec::new());
    };
    let retained = admitted.retained;
    let authority = admitted.authority;
    let summary = authority
        .snapshot
        .get_event(event_id)
        .ok_or_else(|| corrupt("native event is absent from the current projection"))?;
    let event = &retained.event;
    let scope = format!("{EVENT_HOLD_SCOPE}{}", event_id.as_str());
    let holds: BTreeMap<_, _> = authority
        .snapshot
        .holds()
        .filter(|hold| hold.active && hold.scope == scope)
        .take(MAX_EVENT_PIN_ROOTS + 1)
        .map(|hold| (hold.hold_id.clone(), hold))
        .collect();
    if holds.len() > MAX_EVENT_PIN_ROOTS {
        return Err(RecordedDecodeError::Limit);
    }
    if holds.is_empty() {
        return Err(corrupt("native event has no active canonical source pins").into());
    }
    // This is a proof lookup only: the canonical projection above owns hold visibility,
    // releases and deletion aliases. Never reconstruct that authority from this map.
    let hold_resolver = crate::migration::VerifiedMigrationPayloadResolver::new(
        &authority.resolver,
        owner.history.verified_migration_basis(),
        owner.snapshot().deletions.deleted_objects(),
    );
    let mut hold_proofs = BTreeMap::new();
    for batch in owner.ledger().batches() {
        for delta in &batch.deltas {
            owner.admit()?;
            if delta.family != FAMILY_EVIDENCE_HOLD || delta.plane != Plane::Authority {
                continue;
            }
            let (payload, _) = hold_resolver
                .resolve_record_for_delta(delta)
                .map_err(|_| corrupt("native event pin metadata is unavailable"))?
                .ok_or_else(|| corrupt("native event pin metadata is unavailable"))?;
            let ProjectionRecordPayload::EvidenceHold(payload) = payload else {
                return Err(corrupt("native event pin has the wrong payload family").into());
            };
            let Some(hold) = holds.get(&payload.hold_id) else {
                continue;
            };
            if hold.committed_sequence != batch.new_anchor.commit_sequence {
                continue;
            }
            if !payload.active
                || payload.scope != hold.scope
                || payload.target_digest != hold.target_digest
                || delta.witness_digest != Some(hold.target_digest)
                || authority.latest.get(&delta.object_id) != Some(&ObjectRevision::from(delta))
            {
                return Err(
                    corrupt("native event pin differs from its current declaration").into(),
                );
            }
            hold_proofs.insert(payload.hold_id, delta.payload_digest);
        }
    }
    let mut targets: BTreeMap<ContentDigest, BTreeSet<ContentDigest>> = BTreeMap::new();
    for hold in holds.values() {
        let key = ContentDigest::sha256(
            format!("{}\0{}", event_id.as_str(), hold.target_digest.to_text()).as_bytes(),
        );
        if hold.hold_id != format!("hold:event-gop:{}", key.to_text()) {
            return Err(corrupt("native event pin has no canonical daemon identity").into());
        }
        let proof = hold_proofs
            .get(&hold.hold_id)
            .ok_or_else(|| corrupt("native event pin has no current canonical proof"))?;
        targets
            .entry(hold.target_digest)
            .or_default()
            .insert(*proof);
    }
    // Preserve every exact active pin as decode authority, including predecessor chunks
    // outside the event interval. Output selection below remains limited to cited frames.
    let event_pins = Rc::new(
        targets
            .iter()
            .map(|(identity, proofs)| (*identity, proofs.iter().copied().collect::<Vec<_>>()))
            .collect::<BTreeMap<_, _>>(),
    );
    let mut candidates = Vec::new();
    for (identity, proofs) in targets {
        owner.admit()?;
        let import = authority
            .snapshot
            .get_footage_import(&identity)
            .ok_or_else(|| corrupt("pinned native event import is deleted or absent"))?;
        if !summary.sensor_ids.contains(&import.sensor_id)
            || import.capture_interval.latest < event.interval.earliest
            || import.capture_interval.earliest > event.interval.latest
        {
            // Pins can survive a later event revision. They may not move its source scope.
            continue;
        }
        let cited = cited_for_sensor(event, &import.sensor_id);
        if cited.is_empty() {
            continue;
        }
        let current = authority::current_import_from_projection(owner, identity, &authority)?;
        let source = NativeRetainedImport::from_current_import(
            owner,
            identity,
            current,
            Rc::clone(&authority),
            Some(Rc::clone(&event_pins)),
            None,
        )?;
        let media = MediaChunkView::parse(&source.source)
            .map_err(|_| corrupt("native event chunk is invalid"))?;
        let mut frame_indices = Vec::new();
        for index in 0..media.frame_count() {
            owner.admit()?;
            let entry = media
                .frame_entry(index)
                .map_err(|_| corrupt("native event frame entry is invalid"))?;
            if matches_cited_frame(
                &cited,
                identity,
                event.interval,
                entry.timestamp_ns,
                entry.digest,
            ) {
                owner.check_native_digest_available(entry.digest, true)?;
                let _ = media
                    .frame_bytes_verified(index)
                    .map_err(|_| RecordedDecodeError::CustodyMismatch)?;
                frame_indices.push(index);
            }
        }
        if !frame_indices.is_empty() {
            let mut proof_pointers = proofs;
            proof_pointers.extend([summary.revision_digest, retained.event_root, revision]);
            candidates.push(NativeEventSource {
                source,
                frame_indices,
                proof_pointers: proof_pointers.into_iter().collect(),
            });
        }
    }
    if candidates.is_empty() {
        return Err(
            corrupt("native event pins contain no cited frame in the current interval").into(),
        );
    }
    let frames: Vec<_> = candidates
        .iter()
        .map(|candidate| candidate.frame_indices.clone())
        .collect();
    let selected = select_event_frames(&frames, maximum_frames, indices)?;
    Ok(candidates
        .into_iter()
        .zip(selected)
        .filter_map(|(mut candidate, selected)| {
            if selected.is_empty() {
                None
            } else {
                candidate.frame_indices = selected;
                Some(candidate)
            }
        })
        .collect())
}
