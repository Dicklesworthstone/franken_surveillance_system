#![forbid(unsafe_code)]
//! Resolve an imported event to its actual cited source capsules before pixel access.

use std::collections::{BTreeMap, BTreeSet};

use fss_core::{ContentDigest, EventId, EvidenceClass, Plane};
use fss_reference::ReplayCx;
use fss_reference::ingest::recorded_decode::RecordedDecodeError;
use fss_reference::ingest::{RetainedFileImport, RetainedReadLimits};
use fss_reference::retained_source::native::select_event_frames;
use fss_reference::retained_source::{ImmutableRetainedSource, RetainedSource};

use super::HydrationError;
use super::h2_provenance::{MAX_PROVENANCE_OBJECT_BYTES, decode_watch_observation};
use super::h3::{H3HydrationRequest, native_h3_error};
use super::h3_sources::{SelectedSource, VisualSource, VisualSources};

pub(super) fn file_event_sources<'owner, 'authority>(
    owner: &'owner ImmutableRetainedSource<'authority>,
    event_id: &EventId,
    revision: ContentDigest,
    request: &H3HydrationRequest,
    cx: &ReplayCx,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> Result<VisualSources<'owner, 'authority>, HydrationError> {
    let snapshot = owner.snapshot();
    let event = snapshot
        .event(event_id)
        .ok_or_else(|| HydrationError::NotFound("event not found at the selected anchor".into()))?;
    if event.revision_digest != revision {
        return Err(HydrationError::AnchorMismatch(
            "event revision changed".into(),
        ));
    }
    for digest in [revision, event.event_root] {
        if snapshot.deletions.object(digest).is_some() {
            return Err(HydrationError::EvidenceDeleted(
                "event revision metadata is deleted".into(),
            ));
        }
        owner
            .check_object_available(digest)
            .map_err(|error| native_h3_error(error.into()))?;
    }

    let mut cited = BTreeSet::new();
    let mut observations = BTreeSet::new();
    for edge in &event.event.evidence {
        if let Some(capsule) = edge.capsule_digest {
            cited.insert(capsule);
        } else if edge.class == EvidenceClass::Derived {
            // Older recorded watch records can name their source inside the cited
            // observation. The import, index AND capsule must all match verified custody.
            let bytes = owner
                .read_object_bounded(edge.digest, MAX_PROVENANCE_OBJECT_BYTES)
                .map_err(|error| native_h3_error(error.into()))?;
            if let Some((id, _, _, observation)) = decode_watch_observation(&bytes) {
                observations.insert((observation.capsule_digest, id, observation.segment_index));
            }
        }
    }
    let mut wanted = cited.clone();
    wanted.extend(observations.iter().map(|(digest, _, _)| *digest));
    let mut sources = BTreeMap::<ContentDigest, BTreeMap<String, ContentDigest>>::new();
    let mut declarations = 0;
    for batch in owner.ledger().batches() {
        if cancelled() {
            return Err(HydrationError::Cancelled);
        }
        let Some((hex, suffix)) = batch
            .batch_id
            .as_str()
            .strip_prefix("batch:file-import:")
            .and_then(|id| id.split_once(":c"))
        else {
            continue;
        };
        if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        for delta in &batch.deltas {
            if delta.family != "sensor_capsule"
                || delta.plane != Plane::Authority
                || !wanted.contains(&delta.payload_digest)
                || delta.validity.earliest < event.event.interval.earliest
                || delta.validity.latest > event.event.interval.latest
            {
                continue;
            }
            let Some(id) = delta.object_id.as_str().strip_prefix("object:capsule:") else {
                return Err(HydrationError::CustodyFailure(
                    "invalid cited capsule object".into(),
                ));
            };
            if delta.prior_generation.is_some()
                || delta.new_generation != 1
                || !batch.children.contains(&delta.payload_digest)
            {
                return Err(HydrationError::CustodyFailure(
                    "unwitnessed cited capsule".into(),
                ));
            }
            let import = ContentDigest::parse(format!("sha256:{hex}")).map_err(|_| {
                HydrationError::CustodyFailure("invalid capsule import identity".into())
            })?;
            declarations += 1;
            if declarations > wanted.len()
                || sources
                    .entry(import)
                    .or_default()
                    .insert(id.to_owned(), delta.payload_digest)
                    .is_some()
            {
                return Err(HydrationError::CustodyFailure(
                    "ambiguous cited capsule declaration".into(),
                ));
            }
        }
    }

    let mut imports = Vec::new();
    let mut candidates = Vec::new();
    for (import, mut capsule_ids) in sources {
        let retained = RetainedFileImport::open(owner, import, RetainedReadLimits::default(), cx)
            .map_err(|error| native_h3_error(error.into()))?;
        let mut pins = BTreeMap::new();
        for (index, span) in retained.manifest().segment_spans.iter().enumerate() {
            if cancelled() {
                return Err(HydrationError::Cancelled);
            }
            let Some(digest) = capsule_ids.remove(span.capsule_id.as_str()) else {
                continue;
            };
            if !cited.contains(&digest) && !observations.contains(&(digest, import, index as u64)) {
                return Err(HydrationError::CustodyFailure(
                    "observation and source coordinates disagree".into(),
                ));
            }
            if span.segment_index != index {
                return Err(HydrationError::CustodyFailure(
                    "invalid retained segment index".into(),
                ));
            }
            pins.insert(index, digest);
        }
        if !capsule_ids.is_empty() {
            return Err(HydrationError::CustodyFailure(
                "event capsule absent from retained manifest".into(),
            ));
        }
        candidates.push(pins.keys().copied().collect());
        imports.push((import, retained, pins));
    }

    let selection = select_event_frames(
        &candidates,
        request.limits.max_h3_frames,
        &request.segment_indices,
    )
    .map_err(|error| match error {
        RecordedDecodeError::InvalidReceipt => HydrationError::InvalidRequest(
            "event indices must select cited frames from one unambiguous import".into(),
        ),
        RecordedDecodeError::Unavailable => HydrationError::NotFound(
            "event has no cited retained visual frames inside its interval".into(),
        ),
        other => native_h3_error(other),
    })?;
    let entries = imports
        .into_iter()
        .zip(selection)
        .filter_map(|((import_id, retained, pins), frame_indices)| {
            (!frame_indices.is_empty()).then_some(SelectedSource {
                import_id,
                frame_indices,
                source: VisualSource::File {
                    retained,
                    event_capsules: Some(pins),
                },
            })
        })
        .collect();
    Ok(VisualSources {
        entries,
        target_label: format!("event:{}:{}", event_id.as_str(), revision.to_text()),
        proof_pointers: vec![event.event_root.to_text(), revision.to_text()],
    })
}
