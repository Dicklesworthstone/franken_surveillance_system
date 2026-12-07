#![forbid(unsafe_code)]
//! Exact source closure for a bounded prediction prefix spanning native publications.

use std::rc::Rc;

use fss_core::{CanonicalEncode, CanonicalEncoder, ContentDigest};
use fss_pack::MediaChunkView;

use super::{NativeRetainedImport, RecordedDecodeError, authority, corrupt};

/// One verified, contiguous source range in an oldest-to-newest prediction chain.
/// The target frame retains its own ordinary provenance; these ranges explain how its
/// pixels were reconstructed without turning predecessor frames into requested evidence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativePredictionChunk {
    /// Exact retained GOP publication identifier.
    pub root_id: String,
    /// Digest of the complete canonical catalog descriptor.
    pub root_record_digest: ContentDigest,
    /// Current canonical publication generation.
    pub root_generation: u64,
    /// Complete immutable FSMC object digest and canonical import identity.
    pub media_chunk_digest: ContentDigest,
    /// Current canonical FSPP import metadata digest.
    pub import_metadata_digest: ContentDigest,
    /// Commit sequence of the current import declaration.
    pub import_commit_sequence: u64,
    /// First zero-based frame position used from this chunk.
    pub first_frame_index: usize,
    /// Number of contiguous access units used from this chunk.
    pub frame_count: usize,
    /// Original sequence of the first access unit.
    pub first_sequence: u64,
    /// Original sequence of the last access unit.
    pub last_sequence: u64,
    /// Exact logical frame digests, in decoder input order.
    pub source_digests: Vec<ContentDigest>,
    /// Current canonical daemon event hold payloads, empty for ordinary footage queries.
    pub event_hold_proofs: Vec<ContentDigest>,
}

impl CanonicalEncode for NativePredictionChunk {
    fn encode_canonical(&self, e: &mut CanonicalEncoder) {
        e.text(&self.root_id);
        e.digest(self.root_record_digest);
        e.u64(self.root_generation);
        e.digest(self.media_chunk_digest);
        e.digest(self.import_metadata_digest);
        e.u64(self.import_commit_sequence);
        e.u64(self.first_frame_index as u64);
        e.u64(self.frame_count as u64);
        e.u64(self.first_sequence);
        e.u64(self.last_sequence);
        e.u64(self.source_digests.len() as u64);
        for digest in &self.source_digests {
            e.digest(*digest);
        }
        e.u64(self.event_hold_proofs.len() as u64);
        for digest in &self.event_hold_proofs {
            e.digest(*digest);
        }
    }
}

impl<'owner, 'authority> NativeRetainedImport<'owner, 'authority> {
    /// Admit the immediately preceding native publication for this exact source identity.
    /// The index contains unavailable boundaries as well: a deletion or replacement may
    /// never be skipped to assemble a plausible but unauthoritative prediction history.
    pub(super) fn prediction_predecessor(
        &self,
        maximum_source_bytes: usize,
    ) -> Result<Option<NativeRetainedImport<'owner, 'authority>>, RecordedDecodeError> {
        self.owner.admit()?;
        let Some(identity) = self
            .authority
            .native_predecessor_identity(&self.root, &self.import)?
        else {
            return Ok(None);
        };
        if self
            .event_pins
            .as_ref()
            .is_some_and(|pins| pins.get(&identity).is_none_or(Vec::is_empty))
        {
            return Err(
                corrupt("native event prediction dependency has no active source pin").into(),
            );
        }
        let current =
            authority::current_import_from_projection(self.owner, identity, &self.authority)?;
        if current.import.sensor_id != self.import.sensor_id
            || current.import.stream_id != self.import.stream_id
            || current.import.adapter_kind != self.import.adapter_kind
            || current.import.adapter_id != self.import.adapter_id
            || current.import.adapter_generation != self.import.adapter_generation
            || current.mask != self.mask
        {
            return Err(corrupt(
                "native prediction dependency changed its source or privacy binding",
            )
            .into());
        }
        // Enforce the remaining whole-chunk allowance before a predecessor payload read.
        // The ordinary opener also enrolls its complete media/metadata/catalog custody in
        // the shared owner's final rehash, cancellation checks and aggregate read budget.
        let previous = Self::from_current_import(
            self.owner,
            identity,
            current,
            Rc::clone(&self.authority),
            self.event_pins.as_ref().map(Rc::clone),
            Some(maximum_source_bytes),
        )?;
        let previous_media = MediaChunkView::parse(&previous.source)
            .map_err(|_| corrupt("native predecessor media is invalid"))?;
        let current_media = MediaChunkView::parse(&self.source)
            .map_err(|_| corrupt("native target media is invalid"))?;
        let last = previous_media
            .frame_entry(
                previous_media
                    .frame_count()
                    .checked_sub(1)
                    .ok_or_else(|| corrupt("native predecessor has no access units"))?,
            )
            .map_err(|_| corrupt("native predecessor boundary is invalid"))?;
        let first = current_media
            .frame_entry(0)
            .map_err(|_| corrupt("native target boundary is invalid"))?;
        if previous_media.codec() != current_media.codec()
            || last.sequence.checked_add(1) != Some(first.sequence)
            || last.timestamp_ns > first.timestamp_ns
        {
            return Err(corrupt(
                "native prediction boundary changes codec, sequence or receive order",
            )
            .into());
        }
        self.owner.admit()?;
        Ok(Some(previous))
    }

    /// Bind only the exact range consumed by the decoder, with explicit event authority.
    pub(super) fn prediction_chunk(
        &self,
        first_frame_index: usize,
        frame_count: usize,
    ) -> Result<NativePredictionChunk, RecordedDecodeError> {
        self.owner.admit()?;
        // The decoder admits at most 64 access units across the entire prediction chain.
        if frame_count == 0 || frame_count > 64 {
            return Err(RecordedDecodeError::Limit);
        }
        let media = MediaChunkView::parse(&self.source)
            .map_err(|_| corrupt("native prediction media is invalid"))?;
        let end = first_frame_index
            .checked_add(frame_count)
            .filter(|end| *end <= media.frame_count())
            .ok_or_else(|| corrupt("native prediction range is unavailable"))?;
        let mut source_digests = Vec::with_capacity(frame_count);
        let mut first_sequence = None;
        let mut last_sequence: Option<u64> = None;
        for index in first_frame_index..end {
            self.owner.admit()?;
            let entry = media
                .frame_entry(index)
                .map_err(|_| corrupt("native prediction frame is invalid"))?;
            self.owner
                .check_native_digest_available(entry.digest, true)?;
            if last_sequence.is_some_and(|sequence| sequence.checked_add(1) != Some(entry.sequence))
            {
                return Err(corrupt("native prediction range has a sequence gap").into());
            }
            first_sequence.get_or_insert(entry.sequence);
            last_sequence = Some(entry.sequence);
            source_digests.push(entry.digest);
        }
        let event_hold_proofs = match &self.event_pins {
            None => Vec::new(),
            Some(pins) => pins
                .get(&self.import.import_id)
                .filter(|proofs| !proofs.is_empty())
                .cloned()
                .ok_or_else(|| corrupt("native prediction range has no active event source pin"))?,
        };
        Ok(NativePredictionChunk {
            root_id: self.root.root_id.clone(),
            root_record_digest: self.root.record_digest(),
            root_generation: self.root.generation,
            media_chunk_digest: self.import.import_id,
            import_metadata_digest: self.metadata_digest,
            import_commit_sequence: self.commit_sequence,
            first_frame_index,
            frame_count,
            first_sequence: first_sequence.ok_or(RecordedDecodeError::InvalidReceipt)?,
            last_sequence: last_sequence.ok_or(RecordedDecodeError::InvalidReceipt)?,
            source_digests,
            event_hold_proofs,
        })
    }
}
