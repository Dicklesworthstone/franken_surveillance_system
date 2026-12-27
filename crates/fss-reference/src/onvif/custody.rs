#![forbid(unsafe_code)]
//! Existing ONVIF publication checks shared by cold verification and lifecycle previews.
//! Only an existing writer can publish. Immutable reads spend the caller's allowance,
//! including the final reread of every object and publication by the retention owner.

use fss_core::{ContentDigest, LedgerAnchor};
use fss_object::ObjectManifest;
use fss_publication::{LocalPublicationState, SlotName};

use super::metadata::{self, MetadataError, SourceBinding};
use crate::adapter_replay::ReplayAdmission;
use crate::ingest::FileIngestError;
use crate::retained_source::RetainedSite;
use crate::{ReplayCx, RetainedSource};

fn failure(error: FileIngestError) -> MetadataError {
    match error {
        FileIngestError::RetainedReadLimit => MetadataError::Limit,
        FileIngestError::CancellationRequested { .. } => MetadataError::Cancelled,
        _ => MetadataError::Custody,
    }
}

pub(super) fn admit(
    site: RetainedSite<'_, '_>,
    cx: &ReplayCx<impl ReplayAdmission>,
    stage: &'static str,
) -> Result<(), MetadataError> {
    if cx.root_dir() != site.source().root() {
        return Err(MetadataError::Authority);
    }
    metadata::checkpoint(cx, stage)?;
    site.source().verify_read_head().map_err(failure)
}

pub(super) fn read(
    site: RetainedSite<'_, '_>,
    digest: ContentDigest,
    maximum: usize,
    cx: &ReplayCx<impl ReplayAdmission>,
) -> Result<Vec<u8>, MetadataError> {
    match site {
        RetainedSite::Writer(writer) => metadata::read(writer, digest, maximum, cx),
        RetainedSite::Retained(view) => {
            metadata::checkpoint(cx, "onvif_metadata:read")?;
            view.read_object_bounded(digest, maximum).map_err(failure)
        }
    }
}

/// Find the candidate in the exact committed history. For these immutable
/// slots the canonical reachability batch lists the flat manifest children.
/// Discovery grants no membership until reconstruction and publication agree.
pub(super) fn visible(
    site: RetainedSite<'_, '_>,
    slot: &SlotName,
    expected: Option<ContentDigest>,
    cx: &ReplayCx<impl ReplayAdmission>,
) -> Result<ContentDigest, MetadataError> {
    let root = match site {
        RetainedSite::Writer(writer) => {
            let publisher = writer.publisher();
            if publisher.is_broken_slot(slot) {
                return Err(MetadataError::Custody);
            }
            let visible = publisher.root(slot).ok_or(MetadataError::Unavailable)?;
            if visible.state != LocalPublicationState::Durable {
                return Err(MetadataError::Custody);
            }
            publisher
                .require_durable_record(slot)
                .map_err(|_| MetadataError::Custody)?;
            visible.root
        }
        RetainedSite::Retained(view) => {
            let source = site.source();
            let batches = source.ledger().batches();
            if batches.len() > metadata::MAX_HISTORY_BATCHES {
                return Err(MetadataError::Limit);
            }
            let id = format!("batch:local-root:{}", slot.as_str());
            let mut found = None;
            for batch in batches {
                metadata::checkpoint(cx, "onvif_metadata:history")?;
                if batch.batch_id.as_str() != id {
                    continue;
                }
                let [delta] = batch.deltas.as_slice() else {
                    return Err(MetadataError::Custody);
                };
                if found.is_some() {
                    return Err(MetadataError::Custody);
                }
                source
                    .check_recorded_completion(batch.new_anchor.commit_sequence)
                    .map_err(failure)?;
                view.check_publication(slot, delta.payload_digest, batch.children.len())
                    .map_err(failure)?;
                found = Some(delta.payload_digest);
            }
            found.ok_or(MetadataError::Unavailable)?
        }
    };
    if expected.is_some_and(|digest| digest != root) {
        return Err(MetadataError::Custody);
    }
    Ok(root)
}

/// Called only after replaying the source, all required parents, and
/// comparing the complete reconstructed manifest with its retained bytes.
pub(super) fn publication(
    site: RetainedSite<'_, '_>,
    slot: &SlotName,
    manifest: &ObjectManifest,
    binding: &SourceBinding,
    cx: &ReplayCx<impl ReplayAdmission>,
) -> Result<LedgerAnchor, MetadataError> {
    match site {
        RetainedSite::Writer(writer) => {
            metadata::check_publication(writer, slot, manifest, binding, cx)
        }
        RetainedSite::Retained(view) => metadata::check_publication_in_batches(
            view.ledger().batches(),
            slot,
            manifest,
            binding,
            || Ok(manifest.children().to_vec()),
            || metadata::checkpoint(cx, "onvif_metadata:history"),
        ),
    }
}

pub(super) fn finish(site: RetainedSite<'_, '_>, slot: &SlotName) -> Result<(), MetadataError> {
    if let RetainedSite::Writer(writer) = site {
        writer
            .publisher()
            .require_durable_record(slot)
            .map_err(|_| MetadataError::Custody)?;
    }
    site.source().verify_read_head().map_err(failure)
}
