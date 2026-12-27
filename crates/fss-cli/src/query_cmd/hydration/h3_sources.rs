#![forbid(unsafe_code)]
//! One bounded visual request can select the actual retained imports of several cameras.

use std::collections::BTreeMap;

use fss_core::ContentDigest;
use fss_reference::ReplayCx;
use fss_reference::ingest::{RetainedFileImport, RetainedReadLimits};
use fss_reference::retained_source::ImmutableRetainedSource;
use fss_reference::retained_source::native::{NativeRetainedImport, event_sources};

use super::h3::{H3HydrationRequest, native_h3_error};
use super::h3_file_event::file_event_sources;
use super::{HydrationError, HydrationTarget, is_valid_sha256};

pub(super) enum VisualSource<'owner, 'authority> {
    Native(NativeRetainedImport<'owner, 'authority>),
    File {
        retained: RetainedFileImport,
        event_capsules: Option<BTreeMap<usize, ContentDigest>>,
    },
}

pub(super) struct SelectedSource<'owner, 'authority> {
    pub import_id: ContentDigest,
    pub frame_indices: Vec<usize>,
    pub source: VisualSource<'owner, 'authority>,
}

pub(super) struct VisualSources<'owner, 'authority> {
    pub entries: Vec<SelectedSource<'owner, 'authority>>,
    pub target_label: String,
    pub proof_pointers: Vec<String>,
}

/// Called only after launcher, capability and optional native session admission.
pub(super) fn prepare_sources<'owner, 'authority>(
    owner: &'owner ImmutableRetainedSource<'authority>,
    request: &H3HydrationRequest,
    cx: &ReplayCx,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> Result<VisualSources<'owner, 'authority>, HydrationError> {
    if let HydrationTarget::Event {
        event_id,
        revision_digest,
    } = &request.target
    {
        let native = event_sources(
            owner,
            event_id,
            *revision_digest,
            request.limits.max_h3_frames,
            &request.segment_indices,
        )
        .map_err(native_h3_error)?;
        if !native.is_empty() {
            let mut entries = Vec::with_capacity(native.len());
            let mut proof_pointers = Vec::new();
            for selected in native {
                proof_pointers.extend(selected.proof_pointers.into_iter().map(|d| d.to_text()));
                entries.push(SelectedSource {
                    import_id: selected.source.import_identity(),
                    frame_indices: selected.frame_indices,
                    source: VisualSource::Native(selected.source),
                });
            }
            return Ok(VisualSources {
                entries,
                target_label: format!("event:{}:{}", event_id.as_str(), revision_digest.to_text()),
                proof_pointers,
            });
        }
        return file_event_sources(owner, event_id, *revision_digest, request, cx, cancelled);
    }
    let HydrationTarget::Import { import_id } = request.target else {
        return Err(HydrationError::InvalidRequest(
            "event target was not resolved before import hydration".into(),
        ));
    };
    if !is_valid_sha256(import_id) {
        return Err(HydrationError::InvalidRequest(
            "import_id must be a canonical nonzero SHA-256 digest".into(),
        ));
    }
    let frame_indices = if request.segment_indices.is_empty() {
        vec![0]
    } else {
        request.segment_indices.clone()
    };
    let target_label = format!("import:{}", import_id.to_text());
    let source = match NativeRetainedImport::open(owner, import_id).map_err(native_h3_error)? {
        Some(native) => VisualSource::Native(native),
        None => {
            let retained =
                RetainedFileImport::open(owner, import_id, RetainedReadLimits::default(), cx)
                    .map_err(|err| {
                        if err.stable_id() == Some("ERR-EVIDENCE-DELETED-001") {
                            HydrationError::EvidenceDeleted("retained import is deleted".into())
                        } else {
                            HydrationError::NotFound(format!("retained import unavailable: {err}"))
                        }
                    })?;
            VisualSource::File {
                retained,
                event_capsules: None,
            }
        }
    };
    Ok(VisualSources {
        entries: vec![SelectedSource {
            import_id,
            frame_indices,
            source,
        }],
        target_label,
        proof_pointers: Vec::new(),
    })
}
