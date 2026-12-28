#![forbid(unsafe_code)]
//! Read-only source closure for daemon FSMC recordings. No writer, recovery or repair handle
//! is opened. Canonical import visibility, catalog lifecycle and permanent object deletion
//! are independent requirements; surviving pack bytes alone never authorize a frame.

mod authority;
pub(crate) use authority::matches_native_import;
mod decode;
mod event;
mod h2;
pub mod localization;
mod migrated;
mod prediction;
mod privacy;

pub use decode::NativeMaskedFrame;
pub use event::{NativeEventSource, declares_native_event, event_sources, select_event_frames};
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
    PACK_KIND_METADATA, PACK_KIND_OBJECT_MANIFEST, PACK_KIND_RAW_PAYLOAD, ReadonlyCatalogSnapshot,
    RootStatus, VirtualRootRecord,
};
use fss_projection_store::{CoverageStatus, CoverageWitnessPayload, FAMILY_FOOTAGE_IMPORT};

use super::{FileIngestError, ImmutableRetainedSource, RetainedSource, corrupt, read_error};
use crate::ingest::privacy_mask::{MAX_MASK_POLICY_BYTES, MaskBinding, mask_object_id};
use crate::ingest::recorded_decode::RecordedDecodeError;

const MAX_NATIVE_METADATA_BYTES: usize = 64 * 1024;
const MAX_NATIVE_CATALOG_BYTES: usize = 16 * 1024 * 1024;

/// Bounded component for new daemon source identities, binding the complete sensor ID.
///
/// Existing short `sensor:<name>` spellings retain their readable `sensor_<name>`
/// component. Plain names are also preserved, except the reserved `sensor_` prefix.
/// Every other name uses the SHA-256 of its complete original bytes. The `exact:`
/// prefix cannot occur in a legacy component, so a literal name cannot impersonate
/// the digest namespace. The longest component is 70 bytes, leaving room for both
/// full-width generation and ordinal in a 128-byte native GOP object identity.
#[must_use]
pub fn native_sensor_component(sensor: &SensorId) -> String {
    let raw = sensor.as_str();
    if raw.len() <= 48 {
        if let Some(name) = raw.strip_prefix("sensor:")
            && !name.contains(':')
        {
            return format!("sensor_{name}");
        }
        if !raw.contains(':') && !raw.starts_with("sensor_") {
            return raw.to_owned();
        }
    }
    let digest = ContentDigest::sha256(raw.as_bytes()).to_text();
    format!("exact:{}", &digest["sha256:".len()..])
}

/// Preserve unambiguous historical coverage names; otherwise bind the full ordered
/// pair once. Hashing components independently would exceed the stable-ID ceiling
/// for two long names, while joining raw strings could alias colon-separated pairs.
pub fn coverage_object_id(
    sensor: &fss_core::SensorId,
    zone: &str,
) -> Result<fss_core::ObjectId, fss_core::ContractError> {
    let sensor_part = native_sensor_component(sensor);
    if !sensor_part.contains(':')
        && !zone.is_empty()
        && zone.len() <= 48
        && zone
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return fss_core::ObjectId::parse(format!("obj:coverage:{sensor_part}:{zone}"));
    }
    let mut identity = CanonicalEncoder::new();
    identity.text(sensor.as_str());
    identity.text(zone);
    let digest = ContentDigest::sha256(&identity.finish()).to_text();
    fss_core::ObjectId::parse(format!("obj:coverage:exact:{}", &digest["sha256:".len()..]))
}

/// Earlier health writers reported zero remaining conflicts on the release
/// advisory, even though its entire interval was still withheld. Only extend
/// the immediately preceding hold on this exact coverage object. A clean stop,
/// a masked sample or a later point recovery alone is not a health finding.
#[must_use]
pub fn extends_health_hold(
    prior: &CoverageWitnessPayload,
    current: &CoverageWitnessPayload,
    witnessed: bool,
) -> bool {
    witnessed
        && current.health_conflicts == 0
        && current.status == CoverageStatus::NotObservable
        && current.active_gaps > 0
        && prior.health_conflicts > 0
        && prior.status == CoverageStatus::NotObservable
        && prior.sensor_id == current.sensor_id
        && prior.zone_id == current.zone_id
        && current.window.contains(prior.window)
}

/// Validates a native GOP name against its exact sensor and generation and returns
/// its nonzero canonical decimal ordinal. Historical truncated names remain readable;
/// their metadata, source identity and dependency closure still require verification.
#[must_use]
pub fn native_gop_ordinal(root_id: &str, sensor: &SensorId, generation: u64) -> Option<u64> {
    if generation == 0 {
        return None;
    }
    let current = format!("gop:{}:{generation}:", native_sensor_component(sensor));
    let legacy: String = sensor
        .as_str()
        .chars()
        .take(48)
        .map(|ch| if ch == ':' { '_' } else { ch })
        .collect();
    let legacy = format!("gop:{legacy}:{generation}:");
    let suffix = root_id
        .strip_prefix(&current)
        .or_else(|| root_id.strip_prefix(&legacy))?;
    let ordinal = suffix.parse::<u64>().ok()?;
    (ordinal > 0 && suffix == ordinal.to_string()).then_some(ordinal)
}

#[derive(Default)]
pub(super) struct NativeReadState {
    catalog: RefCell<Option<ReadonlyCatalogSnapshot>>,
    objects: RefCell<BTreeMap<ContentDigest, (u16, usize)>>,
    migrated: migrated::RecordedPrefix,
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
            if self.context_cancelled() {
                return Err(super::budget_failure(&self.budget));
            }
            self.budget
                .ensure_valid()
                .map_err(|_| super::budget_failure(&self.budget))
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
                .map_err(|_| super::budget_failure(&self.budget))?;
            let path = roots.join(name);
            let metadata = match fs::symlink_metadata(&path) {
                Ok(metadata) => metadata,
                Err(err) if !required && err.kind() == ErrorKind::NotFound => return Ok(None),
                Err(_) => return Err(corrupt("native catalog or deletion history is unavailable")),
            };
            if !metadata.file_type().is_file() || metadata.len() > MAX_NATIVE_CATALOG_BYTES as u64 {
                return Err(corrupt("native catalog is not a bounded regular file"));
            }
            if metadata.len() > maximum as u64 {
                self.budget.exhaust();
                return Err(FileIngestError::RetainedReadLimit);
            }
            self.native_admit(caller_probe)?;
            let mut bytes = Vec::new();
            File::open(&path)
                .and_then(|file| file.take(maximum as u64 + 1).read_to_end(&mut bytes))
                .map_err(|_| corrupt("native catalog read failed"))?;
            self.native_admit(caller_probe)?;
            self.budget
                .charge(bytes.len())
                .map_err(|_| super::budget_failure(&self.budget))?;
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
        self.read_native_object_inner(digest, kind, maximum, true, false)
    }

    fn migrated_mask(&self, declaration: &fss_core::EvidenceDelta) -> bool {
        self.history
            .verified_migration_basis()
            .is_some_and(|basis| basis.admits_delta(declaration))
    }

    /// A migrated mask points directly at V1 policy bytes. The native writer
    /// commits a projection descriptor and a distinct metadata child. Never
    /// reinterpret an undecodable descriptor as a legacy declaration.
    pub(super) fn native_mask_policy_digest(
        &self,
        declaration: &fss_core::EvidenceDelta,
    ) -> Result<ContentDigest, FileIngestError> {
        if self.migrated_mask(declaration) {
            return Ok(declaration.payload_digest);
        }
        let bytes = self.read_native_object(
            declaration.payload_digest,
            PACK_KIND_METADATA,
            MAX_MASK_POLICY_BYTES,
        )?;
        use fss_projection_store::ProjectionRecordPayload;
        if let Ok(ProjectionRecordPayload::PrivacyMask(mask)) =
            ProjectionRecordPayload::decode_bytes(&bytes)
            && mask_object_id(&mask.sensor_id).as_ref() == Ok(&declaration.object_id)
        {
            return Ok(mask.policy_digest);
        }
        self.budget.fail();
        Err(corrupt(
            "native privacy descriptor differs from the mask authority",
        ))
    }

    pub(super) fn read_native_mask(
        &self,
        declaration: &fss_core::EvidenceDelta,
    ) -> Result<(ContentDigest, Vec<u8>), FileIngestError> {
        if self.migrated_mask(declaration) {
            let digest = declaration.payload_digest;
            return Ok((
                digest,
                self.read_native_metadata(digest, MAX_MASK_POLICY_BYTES)?,
            ));
        }
        let digest = self.native_mask_policy_digest(declaration)?;
        let bytes = self.read_native_object(digest, PACK_KIND_METADATA, MAX_MASK_POLICY_BYTES)?;
        Ok((digest, bytes))
    }

    /// Exact metadata named by the verified migration prefix retains its original pack
    /// kind. Every later object remains subject to the native kind contract.
    pub(super) fn read_native_metadata(
        &self,
        digest: ContentDigest,
        maximum: usize,
    ) -> Result<Vec<u8>, FileIngestError> {
        let legacy = self
            .history
            .verified_migration_basis()
            .is_some_and(|basis| basis.admits_metadata(digest));
        self.read_native_object_inner(digest, PACK_KIND_METADATA, maximum, true, legacy)
    }

    /// The replay adapter calls this only after checking an exact prefix delta and its
    /// original manifest's metadata pointer. Media kinds remain inadmissible.
    fn read_migrated_projection_metadata(
        &self,
        digest: ContentDigest,
        maximum: usize,
    ) -> Result<Vec<u8>, FileIngestError> {
        self.read_native_object_inner(digest, PACK_KIND_METADATA, maximum, true, true)
    }

    fn read_native_object_inner(
        &self,
        digest: ContentDigest,
        kind: u16,
        maximum: usize,
        caller_probe: bool,
        legacy_metadata: bool,
    ) -> Result<Vec<u8>, FileIngestError> {
        let (actual_kind, bytes) = self.read_native_record(digest, maximum, caller_probe)?;
        if actual_kind != kind
            && !(legacy_metadata
                && kind == PACK_KIND_METADATA
                && matches!(
                    actual_kind,
                    PACK_KIND_RAW_PAYLOAD | PACK_KIND_OBJECT_MANIFEST
                ))
        {
            self.budget.fail();
            return Err(corrupt(
                "native pack object kind differs from its source contract",
            ));
        }
        self.observe_native_object(digest, actual_kind, bytes)
    }

    fn read_native_record(
        &self,
        digest: ContentDigest,
        maximum: usize,
        caller_probe: bool,
    ) -> Result<(u16, Vec<u8>), FileIngestError> {
        self.check_native_digest_available(digest, caller_probe)?;
        let cancelled = || {
            if caller_probe {
                self.admission_cancelled()
            } else {
                self.context_cancelled()
            }
        };
        self.history
            .read_native_pack_object(
                digest,
                maximum.min(DEFAULT_MAX_OBJECT_BYTES as usize),
                &self.budget,
                &cancelled,
            )
            .map_err(|error| read_error(&self.budget, error))
    }

    fn observe_native_object(
        &self,
        digest: ContentDigest,
        actual_kind: u16,
        bytes: Vec<u8>,
    ) -> Result<Vec<u8>, FileIngestError> {
        if actual_kind == PACK_KIND_MEDIA_CHUNK {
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
        let observed = (actual_kind, bytes.len());
        let mut objects = self.native.objects.borrow_mut();
        if let Some(original) = objects.get(&digest) {
            if *original != observed {
                self.budget.fail();
                return Err(corrupt(
                    "native metadata kind or length changed during hydration",
                ));
            }
        } else {
            objects.insert(digest, observed);
        }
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
        for &digest in self.custody.borrow().iter() {
            self.check_migrated_custody(digest, false)?;
        }
        let objects = self.native.objects.borrow().clone();
        for (digest, (kind, length)) in objects {
            let _ = self.read_native_object_inner(digest, kind, length, false, false)?;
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
        if native_gop_ordinal(root_id, &import.sensor_id, generation).is_none()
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
            let bytes = self
                .owner
                .read_native_metadata(retained.digest, MAX_NATIVE_METADATA_BYTES)?;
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

#[cfg(test)]
mod identity_tests {
    use std::collections::BTreeSet;

    use super::{native_gop_ordinal, native_sensor_component};
    use fss_core::{ContractError, ObjectId, SensorId};

    #[test]
    fn native_source_names_preserve_common_ids_and_separate_valid_aliases()
    -> Result<(), ContractError> {
        let ordinary = SensorId::parse("sensor:front-door")?;
        assert_eq!(native_sensor_component(&ordinary), "sensor_front-door");
        let plain = SensorId::parse("front-door")?;
        assert_eq!(native_sensor_component(&plain), "front-door");

        let shared_prefix = "x".repeat(120);
        let raw_names = [
            "sensor:front-door".to_owned(),
            "sensor_front-door".to_owned(),
            "sensor:a:b".to_owned(),
            "sensor:a_b".to_owned(),
            "sensor_a:b".to_owned(),
            format!("sensor:{shared_prefix}a"),
            format!("sensor:{shared_prefix}b"),
            format!("exact:{}", "a".repeat(64)),
            "exact".to_owned(),
        ];
        let mut components = BTreeSet::new();
        for raw in raw_names {
            let sensor = SensorId::parse(&raw)?;
            let component = native_sensor_component(&sensor);
            assert!(components.insert(component.clone()), "aliased sensor {raw}");
            assert!(component.len() <= 70);
            // Keep metadata IDs bounded at the full u64 generation/ordinal widths.
            ObjectId::parse(format!(
                "obj:footage:gop:{component}:{}:{}",
                u64::MAX,
                u64::MAX
            ))?;
        }
        let hashed = native_sensor_component(&SensorId::parse("sensor:a:b")?);
        let impostor = SensorId::parse(&hashed)?;
        assert_ne!(native_sensor_component(&impostor), hashed);
        Ok(())
    }

    #[test]
    fn native_ordinals_accept_current_and_historical_names_without_relaxing_counters()
    -> Result<(), ContractError> {
        let sensor = SensorId::parse("sensor:a:b")?;
        let component = native_sensor_component(&sensor);
        let current = format!("gop:{component}:7:23");
        assert_eq!(native_gop_ordinal(&current, &sensor, 7), Some(23));
        assert_eq!(
            native_gop_ordinal("gop:sensor_a_b:7:23", &sensor, 7),
            Some(23)
        );
        assert_eq!(native_gop_ordinal(&current, &sensor, 8), None);
        let alias = SensorId::parse("sensor:a_b")?;
        assert_eq!(native_gop_ordinal(&current, &alias, 7), None);
        for suffix in [
            "0",
            "00",
            "01",
            "+1",
            "-1",
            "1:2",
            "18446744073709551616",
            "",
        ] {
            assert_eq!(
                native_gop_ordinal(&format!("gop:{component}:7:{suffix}"), &sensor, 7),
                None,
                "accepted noncanonical ordinal {suffix}"
            );
        }
        assert_eq!(
            native_gop_ordinal(&format!("gop:{component}:0:1"), &sensor, 0),
            None
        );
        assert_eq!(
            native_gop_ordinal(
                &format!("gop:{component}:{}:{}", u64::MAX, u64::MAX),
                &sensor,
                u64::MAX
            ),
            Some(u64::MAX)
        );
        let long_sensor = SensorId::parse(format!("sensor:{}", "x".repeat(80)))?;
        let legacy = long_sensor
            .as_str()
            .chars()
            .take(48)
            .collect::<String>()
            .replace(':', "_");
        assert_eq!(
            native_gop_ordinal(&format!("gop:{legacy}:1:9"), &long_sensor, 1),
            Some(9)
        );
        Ok(())
    }
}
