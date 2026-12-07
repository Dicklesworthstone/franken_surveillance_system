#![forbid(unsafe_code)]
//! Exact historical encoded-source custody for an original snapshot control.

use fss_core::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest,
    ContractError, SensorId, StreamId,
};

use super::{check_digest, json_string};

/// Maximum size of a daemon GOP catalog root identity, matching the pack contract.
pub const MAX_SNAPSHOT_ROOT_ID_BYTES: usize = 128;

/// Identifies the exact encoded frame read back from a live, canonically imported GOP.
///
/// This proves source custody at the enclosing observation anchor. It does not promise
/// future retention, independent picture decodability, or a rendered image export.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SnapshotSourceReceipt {
    /// Live daemon GOP root whose metadata and source object were verified.
    pub root_id: String,
    /// Content identity of the verified FSMC source object.
    pub media_chunk_digest: ContentDigest,
    /// Content identity of the canonical FootageImport metadata.
    pub import_metadata_digest: ContentDigest,
    /// Exact entry within the verified source chunk.
    pub frame_index: u32,
    /// Original requested camera; must equal the enclosing control target.
    pub sensor_id: SensorId,
    /// Exact source session identity.
    pub stream_id: StreamId,
    /// Original immutable stream generation.
    pub stream_generation: u64,
    /// Original frame sequence within that stream generation.
    pub sequence: u64,
    /// Source's original host receipt time, without a stronger capture-time claim.
    pub host_receive_ns: i128,
    /// Recomputed identity of the exact retained encoded access unit.
    pub source_digest: ContentDigest,
    /// Exact byte length of that encoded access unit.
    pub source_bytes: u64,
    /// Canonical commit containing the original import that was verified at observation.
    pub import_commit_sequence: u64,
}

impl SnapshotSourceReceipt {
    /// Rejects malformed or unbounded source identities before they can claim custody.
    pub fn validate(&self) -> Result<(), ContractError> {
        if !self.root_id.starts_with("gop:")
            || self.root_id.len() > MAX_SNAPSHOT_ROOT_ID_BYTES
            || self.root_id.len() <= 4
            || !self
                .root_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
            || self.stream_generation == 0
            || self.sequence == 0
            || self.source_bytes == 0
            || self.import_commit_sequence == 0
        {
            return Err(ContractError::InvalidIdentifier);
        }
        for digest in [
            self.media_chunk_digest,
            self.import_metadata_digest,
            self.source_digest,
        ] {
            check_digest(digest)?;
        }
        Ok(())
    }

    /// Stable bounded JSON projection; source bytes are never embedded in the receipt.
    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            concat!(
                "{{\"root_id\":{},\"media_chunk_digest\":\"{}\",",
                "\"import_metadata_digest\":\"{}\",\"frame_index\":{},",
                "\"sensor_id\":{},\"stream_id\":{},\"stream_generation\":{},",
                "\"sequence\":{},\"host_receive_ns\":\"{}\",",
                "\"source_digest\":\"{}\",\"source_bytes\":{},",
                "\"import_commit_sequence\":{}}}"
            ),
            json_string(&self.root_id),
            self.media_chunk_digest.to_text(),
            self.import_metadata_digest.to_text(),
            self.frame_index,
            json_string(self.sensor_id.as_str()),
            json_string(self.stream_id.as_str()),
            self.stream_generation,
            self.sequence,
            self.host_receive_ns,
            self.source_digest.to_text(),
            self.source_bytes,
            self.import_commit_sequence,
        )
    }
}

impl CanonicalEncode for SnapshotSourceReceipt {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(&self.root_id);
        encoder.digest(self.media_chunk_digest);
        encoder.digest(self.import_metadata_digest);
        encoder.u32(self.frame_index);
        self.sensor_id.encode_canonical(encoder);
        self.stream_id.encode_canonical(encoder);
        encoder.u64(self.stream_generation);
        encoder.u64(self.sequence);
        encoder.i128(self.host_receive_ns);
        encoder.digest(self.source_digest);
        encoder.u64(self.source_bytes);
        encoder.u64(self.import_commit_sequence);
    }

    fn try_canonical_bytes(&self) -> Result<Vec<u8>, ContractError> {
        self.validate()?;
        let mut encoder = CanonicalEncoder::new();
        self.encode_canonical(&mut encoder);
        encoder.finish_checked()
    }
}

impl CanonicalDecode for SnapshotSourceReceipt {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let root_id = decoder.text()?;
        if root_id.len() > MAX_SNAPSHOT_ROOT_ID_BYTES {
            return Err(ContractError::InvalidIdentifier);
        }
        let result = Self {
            root_id: root_id.to_owned(),
            media_chunk_digest: decoder.digest()?,
            import_metadata_digest: decoder.digest()?,
            frame_index: decoder.u32()?,
            sensor_id: SensorId::decode_canonical(decoder)?,
            stream_id: StreamId::decode_canonical(decoder)?,
            stream_generation: decoder.u64()?,
            sequence: decoder.u64()?,
            host_receive_ns: decoder.i128()?,
            source_digest: decoder.digest()?,
            source_bytes: decoder.u64()?,
            import_commit_sequence: decoder.u64()?,
        };
        result.validate()?;
        Ok(result)
    }
}
