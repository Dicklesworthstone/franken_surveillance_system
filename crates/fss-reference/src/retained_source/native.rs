#![forbid(unsafe_code)]
//! Read-only source closure for daemon FSMC recordings. No writer, recovery or repair handle
//! is opened. Canonical import visibility, catalog lifecycle and permanent object deletion
//! are independent requirements; surviving pack bytes alone never authorize a frame.

mod authority;
mod decode;
mod event;
mod h2;
pub mod localization;
mod prediction;
mod privacy;

pub use decode::NativeMaskedFrame;
pub use event::{NativeEventSource, event_sources, select_event_frames};
pub use h2::{NativeEventExplanation, NativeExplanationPrivacyBinding, event_explanation};
pub use localization::{
    NativeLocalization, NativeLumaDecodeLimits, NativeLumaProvenance, localize_native_frame,
};
pub use prediction::NativePredictionChunk;
pub use privacy::{VerifiedObservationPrivacy, verify_observation_privacy};

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::rc::Rc;

use fss_core::{CanonicalEncode, CanonicalEncoder, ClockBasis, ContentDigest, SensorId, StreamId};
use fss_pack::{
    DEFAULT_MAX_OBJECT_BYTES, MEDIA_FRAME_FLAG_CONFIG, MEDIA_FRAME_FLAG_DISCONTINUITY,
    MEDIA_FRAME_FLAG_KEYFRAME, MediaChunkView, MediaCodec, PACK_KIND_MEDIA_CHUNK,
    PACK_KIND_METADATA, ReadonlyCatalogSnapshot, RootStatus, VirtualRootRecord,
};
use fss_projection_store::FAMILY_FOOTAGE_IMPORT;

use super::{FileIngestError, ImmutableRetainedSource, RetainedSource, corrupt, read_error};
use crate::ingest::privacy_mask::MaskBinding;
use crate::ingest::recorded_decode::RecordedDecodeError;

const MAX_NATIVE_METADATA_BYTES: usize = 64 * 1024;
const MAX_NATIVE_CATALOG_BYTES: usize = 16 * 1024 * 1024;

#[derive(Default)]
pub(super) struct NativeReadState {
    catalog: RefCell<Option<ReadonlyCatalogSnapshot>>,
    objects: RefCell<BTreeMap<ContentDigest, (u16, usize)>>,
    media_read_bytes: Cell<u64>,
}

impl ImmutableRetainedSource<'_> {
    /// Native media payload bytes returned by successful reads, including final rehashes
    /// and event-discovery candidates that were not selected for output. Metadata remains
    /// separately represented in aggregate `usage()`; this excludes filesystem framing.
    #[must_use]
    pub fn native_media_read_bytes(&self) -> u64 {
        self.native.media_read_bytes.get()
    }

    fn native_admit(&self, caller_probe: bool) -> Result<(), FileIngestError> {
        if caller_probe {
            self.admit()
        } else {
            // The final closure pass follows the last arbitrary caller callback.
            self.cx
                .checkpoint(super::STAGE)
                .map_err(|_| super::cancelled_error())?;
            self.budget
                .ensure_valid()
                .map_err(|_| corrupt("native retained read allowance is no longer usable"))
        }
    }

    fn read_native_catalog(
        &self,
        caller_probe: bool,
    ) -> Result<ReadonlyCatalogSnapshot, FileIngestError> {
        let roots = self.history.replay_objects_root().join("roots");
        self.native_admit(caller_probe)?;
        if !fs::symlink_metadata(&roots)
            .map_err(|_| corrupt("native root catalog is unavailable"))?
            .file_type()
            .is_dir()
        {
            return Err(corrupt("native root catalog is not a directory"));
        }
        let read = |name: &str, required: bool| -> Result<Option<Vec<u8>>, FileIngestError> {
            self.native_admit(caller_probe)?;
            let maximum = self
                .budget
                .allowance(MAX_NATIVE_CATALOG_BYTES)
                .map_err(|_| corrupt("native catalog read allowance exhausted"))?;
            let path = roots.join(name);
            let metadata = match fs::symlink_metadata(&path) {
                Ok(metadata) => metadata,
                Err(err) if !required && err.kind() == ErrorKind::NotFound => return Ok(None),
                Err(_) => return Err(corrupt("native catalog or deletion history is unavailable")),
            };
            if !metadata.file_type().is_file() || metadata.len() > maximum as u64 {
                return Err(corrupt("native catalog is not a bounded regular file"));
            }
            self.native_admit(caller_probe)?;
            let mut bytes = Vec::new();
            File::open(&path)
                .and_then(|file| file.take(maximum as u64 + 1).read_to_end(&mut bytes))
                .map_err(|_| corrupt("native catalog read failed"))?;
            self.native_admit(caller_probe)?;
            self.budget
                .charge(bytes.len())
                .map_err(|_| corrupt("native catalog read allowance exhausted"))?;
            if bytes.len() > maximum || bytes.len() as u64 != metadata.len() {
                return Err(corrupt("native catalog changed during bounded read"));
            }
            Ok(Some(bytes))
        };
        let result = (|| {
            let snapshot = read("catalog.snap", false)?;
            let journal =
                read("catalog.fssr", true)?.ok_or_else(|| corrupt("missing native catalog"))?;
            let tombstones = read("object-tombstones.fssr", true)?
                .ok_or_else(|| corrupt("missing native deletion history"))?;
            ReadonlyCatalogSnapshot::decode(snapshot.as_deref(), &journal, &tombstones)
                .map_err(|_| corrupt("native catalog or deletion history failed verification"))
        })();
        if result.is_err() {
            self.budget.fail();
        }
        result
    }

    fn ensure_native_catalog(&self, caller_probe: bool) -> Result<(), FileIngestError> {
        self.native_admit(caller_probe)?;
        if self.native.catalog.borrow().is_none() {
            let catalog = self.read_native_catalog(caller_probe)?;
            *self.native.catalog.borrow_mut() = Some(catalog);
        }
        Ok(())
    }

    /// Logical frame digests live inside FSMC rather than as separate pack records.
    /// Their permanent deletion authority must still be checked before decoding.
    fn check_native_digest_available(
        &self,
        digest: ContentDigest,
        caller_probe: bool,
    ) -> Result<(), FileIngestError> {
        self.ensure_native_catalog(caller_probe)?;
        if self.snapshot.deletions.object(digest).is_some() {
            self.budget.fail();
            return Err(corrupt("native source has committed deletion authority"));
        }
        let reason = self
            .native
            .catalog
            .borrow()
            .as_ref()
            .and_then(|catalog| catalog.deletion_reason(digest));
        if let Some(reason) = reason {
            self.budget.fail();
            return Err(FileIngestError::EvidenceDeleted {
                import_identity: digest,
                plan_digest: reason,
            });
        }
        Ok(())
    }

    fn read_native_object(
        &self,
        digest: ContentDigest,
        kind: u16,
        maximum: usize,
    ) -> Result<Vec<u8>, FileIngestError> {
        self.read_native_object_inner(digest, kind, maximum, true)
    }

    fn read_native_object_inner(
        &self,
        digest: ContentDigest,
        kind: u16,
        maximum: usize,
        caller_probe: bool,
    ) -> Result<Vec<u8>, FileIngestError> {
        self.check_native_digest_available(digest, caller_probe)?;
        let cancelled = || {
            if caller_probe {
                self.admission_cancelled()
            } else {
                self.cx.checkpoint(super::STAGE).is_err()
            }
        };
        let (actual_kind, bytes) = self
            .history
            .read_native_pack_object(
                digest,
                maximum.min(DEFAULT_MAX_OBJECT_BYTES as usize),
                &self.budget,
                &cancelled,
            )
            .map_err(|error| read_error(&self.budget, self.cx, self.cancelled, error))?;
        if actual_kind != kind {
            self.budget.fail();
            return Err(corrupt(
                "native pack object kind differs from its source contract",
            ));
        }
        if kind == PACK_KIND_MEDIA_CHUNK {
            let total = self
                .native
                .media_read_bytes
                .get()
                .checked_add(bytes.len() as u64)
                .ok_or_else(|| {
                    self.budget.fail();
                    corrupt("native media read accounting overflowed")
                })?;
            self.native.media_read_bytes.set(total);
        }
        self.native
            .objects
            .borrow_mut()
            .insert(digest, (kind, bytes.len()));
        Ok(bytes)
    }

    pub(super) fn revalidate_native(&self) -> Result<(), FileIngestError> {
        let expected = self
            .native
            .catalog
            .borrow()
            .as_ref()
            .map(ReadonlyCatalogSnapshot::observation_digest);
        let Some(expected) = expected else {
            return Ok(());
        };
        let objects = self.native.objects.borrow().clone();
        for (digest, (kind, length)) in objects {
            let _ = self.read_native_object_inner(digest, kind, length, false)?;
        }
        // Source, catalog and deletion reads occur after the last caller callback.
        // A partial deletion append or any catalog change refuses the complete derivative.
        if self.read_native_catalog(false)?.observation_digest() != expected {
            self.budget.fail();
            return Err(corrupt(
                "native publication or deletion authority changed during hydration",
            ));
        }
        Ok(())
    }
}

/// Exact native source identity. FSMC frames have no SensorCapsule; this provenance binds the
/// actual canonical import, catalog generation and original frame rather than inventing one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeFrameProvenance {
    /// Stable live GOP publication identifier.
    pub root_id: String,
    /// Canonical catalog descriptor digest.
    pub root_record_digest: ContentDigest,
    /// Publication and canonical object generation.
    pub root_generation: u64,
    /// SHA-256 of the complete original FSMC chunk; also its import identity.
    pub media_chunk_digest: ContentDigest,
    /// Canonical FSPP import metadata digest.
    pub import_metadata_digest: ContentDigest,
    /// Commit sequence of the current import publication.
    pub import_commit_sequence: u64,
    /// Sensor bound by canonical import metadata.
    pub sensor_id: SensorId,
    /// Exact original logical stream.
    pub stream_id: StreamId,
    /// Source adapter stream generation.
    pub stream_generation: u64,
    /// Zero-based frame position inside this exact chunk.
    pub frame_index: usize,
    /// Original source frame sequence number.
    pub sequence: u64,
    /// Original source host-monotonic receive timestamp; not a UTC assertion.
    pub host_receive_ns: i128,
    /// SHA-256 of the selected original encoded frame bytes.
    pub source_digest: ContentDigest,
    /// Original encoded frame byte length.
    pub source_bytes: u64,
    /// Retained codec identity.
    pub codec: MediaCodec,
    /// Exact frame flags retained in the FSMC table.
    pub flags: u16,
    /// Native decoder and declared colour-transform identity, including privacy binding.
    pub decoder_identity: ContentDigest,
    /// First verified access unit for a predicted picture, in the same immutable media chunk.
    pub prediction_start: Option<usize>,
    /// Exact decode ranges, oldest first, when prediction crosses retained chunk boundaries.
    /// The final entry contains the selected frame; predecessors remain decoder inputs only.
    pub prediction_chain: Option<Vec<NativePredictionChunk>>,
    /// SHA-256 of the complete privacy-screened RGB image before crop or downscale.
    pub masked_rgb_sha256: ContentDigest,
}

impl CanonicalEncode for NativeFrameProvenance {
    fn encode_canonical(&self, e: &mut CanonicalEncoder) {
        e.text(&self.root_id);
        e.digest(self.root_record_digest);
        e.u64(self.root_generation);
        e.digest(self.media_chunk_digest);
        e.digest(self.import_metadata_digest);
        e.u64(self.import_commit_sequence);
        self.sensor_id.encode_canonical(e);
        self.stream_id.encode_canonical(e);
        e.u64(self.stream_generation);
        e.u64(self.frame_index as u64);
        e.u64(self.sequence);
        e.i128(self.host_receive_ns);
        e.digest(self.source_digest);
        e.u64(self.source_bytes);
        e.u8(self.codec.to_tag());
        e.u32(u32::from(self.flags));
        e.digest(self.decoder_identity);
        e.digest(self.masked_rgb_sha256);
        if let Some(first) = self.prediction_start {
            e.u64(first as u64);
        }
        // Preserve independent-frame and same-chunk receipt bytes exactly.
        if let Some(chain) = &self.prediction_chain {
            e.text("fss.native.prediction-chain.v1");
            e.u64(chain.len() as u64);
            for chunk in chain {
                chunk.encode_canonical(e);
            }
        }
    }
}

/// Open exact native GOP source, retaining no writable filesystem or publication handle.
pub struct NativeRetainedImport<'owner, 'authority> {
    owner: &'owner ImmutableRetainedSource<'authority>,
    root: VirtualRootRecord,
    import: fss_projection_store::FootageImportPayload,
    metadata_digest: ContentDigest,
    commit_sequence: u64,
    stream_generation: u64,
    source: Vec<u8>,
    mask: MaskBinding,
    authority: Rc<authority::CurrentProjection>,
    event_pins: Option<Rc<BTreeMap<ContentDigest, Vec<ContentDigest>>>>,
}

impl<'owner, 'authority> NativeRetainedImport<'owner, 'authority> {
    /// Returns `None` only when this identity has never been declared as a native GOP import.
    /// A deleted, superseded, damaged or incomplete native declaration is an error and must
    /// never fall back to file-import custody or another same-content publication.
    pub fn open(
        owner: &'owner ImmutableRetainedSource<'authority>,
        identity: ContentDigest,
    ) -> Result<Option<Self>, RecordedDecodeError> {
        owner.admit()?;
        if !owner.ledger().batches().iter().any(|batch| {
            batch.deltas.iter().any(|delta| {
                delta.family == FAMILY_FOOTAGE_IMPORT
                    && delta.object_id.as_str().starts_with("obj:footage:gop:")
                    && delta.witness_digest == Some(identity)
            })
        }) {
            return Ok(None);
        }
        if !owner.history.has_native_packs() {
            return Err(corrupt("declared native source has no pack custody").into());
        }
        owner.refuse_deleted_import(identity)?;
        let authority = Rc::new(authority::current_projection(owner)?);
        let current = authority::current_import_from_projection(owner, identity, &authority)?;
        Self::from_current_import(owner, identity, current, authority, None, None).map(Some)
    }

    /// Event hydration shares one replay without weakening the ordinary import opener.
    fn from_current_import(
        owner: &'owner ImmutableRetainedSource<'authority>,
        identity: ContentDigest,
        current: authority::CurrentImport,
        authority: Rc<authority::CurrentProjection>,
        event_pins: Option<Rc<BTreeMap<ContentDigest, Vec<ContentDigest>>>>,
        maximum_source_bytes: Option<usize>,
    ) -> Result<Self, RecordedDecodeError> {
        owner.admit()?;
        owner.refuse_deleted_import(identity)?;
        if !owner.history.has_native_packs()
            || !current
                .delta
                .object_id
                .as_str()
                .starts_with("obj:footage:gop:")
        {
            return Err(corrupt("event source has no native GOP declaration").into());
        }
        let delta = &current.delta;
        let import = current.import;
        let root_id = delta
            .object_id
            .as_str()
            .strip_prefix("obj:footage:")
            .ok_or_else(|| corrupt("current native import has no GOP publication identity"))?;
        owner.ensure_native_catalog(true)?;
        let catalog = owner.native.catalog.borrow();
        let entry = catalog
            .as_ref()
            .and_then(|catalog| catalog.get_root(root_id))
            .ok_or_else(|| corrupt("native GOP root was not published"))?;
        if !matches!(entry.status, RootStatus::Live) {
            return Err(corrupt("native GOP publication is not live").into());
        }
        let root = entry.record.clone();
        drop(catalog);
        let generation = import
            .adapter_generation
            .strip_prefix("gen:")
            .and_then(|number| number.parse::<u64>().ok())
            .filter(|number| *number > 0)
            .ok_or_else(|| corrupt("native import has invalid stream generation"))?;
        let sensor_part: String = import
            .sensor_id
            .as_str()
            .chars()
            .take(48)
            .map(|ch| {
                if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
                    ch
                } else {
                    '_'
                }
            })
            .collect();
        let prefix = format!("gop:{sensor_part}:{generation}:");
        if !root_id
            .strip_prefix(&prefix)
            .and_then(|number| number.parse::<u64>().ok())
            .is_some_and(|number| number > 0)
            || !matches!(root.kind.as_str(), "media-gop-v1" | "media-gop-v2")
            || root.root_digest != identity
            || import.import_id != identity
            || import.manifest_digest != identity
            || !import.completed
            || root.generation != delta.new_generation
            || root.metadata_digest != Some(delta.payload_digest)
            || root.child_count != import.capsule_count
            || root.created_at_ns != import.capture_interval.latest
            || delta.validity != import.capture_interval
            || delta.witness_digest != Some(identity)
            || import
                .total_bytes
                .checked_add(current.metadata_bytes as u64)
                != Some(root.total_payload_bytes)
        {
            return Err(
                corrupt("native catalog closure differs from current canonical import").into(),
            );
        }
        // Resolve the native privacy wrapper before any pixels can be decoded.
        let mask = current.mask;
        let length = usize::try_from(import.total_bytes).map_err(|_| RecordedDecodeError::Limit)?;
        if maximum_source_bytes.is_some_and(|maximum| length > maximum) {
            return Err(RecordedDecodeError::Limit);
        }
        if event_pins
            .as_ref()
            .is_some_and(|pins| pins.get(&identity).is_none_or(Vec::is_empty))
        {
            return Err(corrupt("native event source has no active dependency pin").into());
        }
        let source = owner.read_native_object(identity, PACK_KIND_MEDIA_CHUNK, length)?;
        let media =
            MediaChunkView::parse(&source).map_err(|_| corrupt("native media chunk is invalid"))?;
        if source.len() != length
            || media.stream_id() != import.stream_id.as_str()
            || media.frame_count() as u64 != import.capsule_count
            || media.clock_basis() != ClockBasis::HostMonotonic
            || media.window_start_ns() != import.capture_interval.earliest
            || media.window_end_ns() != import.capture_interval.latest
        {
            return Err(corrupt("native media differs from canonical source descriptor").into());
        }
        let mut previous = None;
        for index in 0..media.frame_count() {
            owner.admit()?;
            let frame = media
                .frame_entry(index)
                .map_err(|_| corrupt("native frame entry is invalid"))?;
            if frame.sequence == 0
                || frame.payload_len == 0
                || frame.timestamp_ns < media.window_start_ns()
                || frame.timestamp_ns > media.window_end_ns()
                || frame.flags
                    & !(MEDIA_FRAME_FLAG_KEYFRAME
                        | MEDIA_FRAME_FLAG_CONFIG
                        | MEDIA_FRAME_FLAG_DISCONTINUITY)
                    != 0
                || previous.is_some_and(|(sequence, time)| {
                    frame.sequence <= sequence || frame.timestamp_ns < time
                })
            {
                return Err(corrupt("native frame order, timestamp or flags are ambiguous").into());
            }
            previous = Some((frame.sequence, frame.timestamp_ns));
        }
        Ok(Self {
            owner,
            root,
            import,
            metadata_digest: delta.payload_digest,
            commit_sequence: current.commit_sequence,
            stream_generation: generation,
            source,
            mask,
            authority,
            event_pins,
        })
    }

    /// Canonical import identity, equal to the exact whole FSMC chunk digest.
    #[must_use]
    pub fn import_identity(&self) -> ContentDigest {
        self.import.import_id
    }

    /// Number of source frames in this exact committed chunk.
    #[must_use]
    pub fn frame_count(&self) -> usize {
        self.import.capsule_count as usize
    }

    /// Existing privacy binding resolved from canonical native policy metadata.
    #[must_use]
    pub fn mask_binding(&self) -> &MaskBinding {
        &self.mask
    }

    /// Canonical sensor of the current import.
    #[must_use]
    pub fn sensor_id(&self) -> &SensorId {
        &self.import.sensor_id
    }

    /// Complete source chunk bytes actually read once; final custody is re-read by the owner.
    #[must_use]
    pub fn source_bytes(&self) -> usize {
        self.source.len()
    }

    /// Rehash the policy applied to these pixels before the owner's final revalidation.
    /// Its FSPP wrapper and the complete current authority are also revalidated by that owner.
    pub fn revalidate_mask(&self) -> Result<(), RecordedDecodeError> {
        if let MaskBinding::Policy(retained) = &self.mask {
            let bytes = self.owner.read_native_object(
                retained.digest,
                PACK_KIND_METADATA,
                MAX_NATIVE_METADATA_BYTES,
            )?;
            let policy = crate::ingest::privacy_mask::PrivacyMaskPolicy::from_bytes(
                &bytes,
                retained.digest,
            )?;
            if policy != retained.policy {
                return Err(crate::ingest::privacy_mask::PrivacyMaskError::InvalidRecord.into());
            }
        }
        Ok(())
    }
}
