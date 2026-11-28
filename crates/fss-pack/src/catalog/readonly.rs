#![forbid(unsafe_code)]
//! Immutable catalog/deletion observation from caller-bounded bytes. No recovery or writes.

use std::collections::{BTreeSet, HashMap};

use fss_core::{CanonicalEncoder, ContentDigest};

use super::codec::{
    JOURNAL_HEADER_LEN, JOURNAL_TRAILER_LEN, apply_journal_op, decode_snapshot,
};
use super::{
    CATALOG_FORMAT_VERSION, CATALOG_JOURNAL_MAGIC, CatalogRootEntry, MAX_JOURNAL_BODY_BYTES,
};
use crate::crc32c::crc32c;
use crate::error::PackError;
use crate::retention::ObjectTombstoneLog;

/// Exact read-only observation of root publication and permanent object deletions.
///
/// Callers must bound and meter all three inputs before loading them, and compare a fresh
/// observation before releasing source bytes. This type never acquires the writer lock,
/// truncates a torn journal, creates files, or treats an incomplete deletion as absence.
#[derive(Clone, Debug)]
pub struct ReadonlyCatalogSnapshot {
    entries: HashMap<String, CatalogRootEntry>,
    deleted: HashMap<[u8; 32], ContentDigest>,
    digest: ContentDigest,
}

impl ReadonlyCatalogSnapshot {
    /// Decode the native catalog snapshot, complete journal, and mandatory deletion log.
    pub fn decode(
        snapshot: Option<&[u8]>,
        journal: &[u8],
        tombstones: &[u8],
    ) -> Result<Self, PackError> {
        let (snapshot_seq, mut entries, mut ordered, mut live, mut payload_bytes) = match snapshot {
            Some(bytes) => decode_snapshot(bytes)?,
            None => (0, HashMap::new(), BTreeSet::new(), 0, 0),
        };
        let mut offset = 0_usize;
        let mut previous = None;
        let mut applied = snapshot_seq;
        while offset < journal.len() {
            let header = journal
                .get(offset..offset.saturating_add(JOURNAL_HEADER_LEN))
                .ok_or_else(|| invalid("catalog journal has an incomplete header"))?;
            if header[..4] != CATALOG_JOURNAL_MAGIC
                || u16::from_be_bytes([header[4], header[5]]) != CATALOG_FORMAT_VERSION
            {
                return Err(invalid("catalog journal header is invalid"));
            }
            let op = u16::from_be_bytes([header[6], header[7]]);
            let sequence = u64::from_be_bytes(
                header[8..16]
                    .try_into()
                    .map_err(|_| invalid("catalog sequence"))?,
            );
            let length = u32::from_be_bytes(
                header[16..20]
                    .try_into()
                    .map_err(|_| invalid("catalog length"))?,
            ) as usize;
            if length > MAX_JOURNAL_BODY_BYTES
                || sequence == 0
                || previous.is_some_and(|prior: u64| prior.checked_add(1) != Some(sequence))
            {
                return Err(invalid("catalog journal bounds or sequence are invalid"));
            }
            let end = offset
                .checked_add(JOURNAL_HEADER_LEN + length + JOURNAL_TRAILER_LEN)
                .ok_or(PackError::ArithmeticOverflow)?;
            let frame = journal
                .get(offset..end)
                .ok_or_else(|| invalid("catalog journal has an incomplete frame"))?;
            let crc_pos = frame.len() - JOURNAL_TRAILER_LEN;
            let stored = u32::from_be_bytes(
                frame[crc_pos..]
                    .try_into()
                    .map_err(|_| invalid("catalog checksum"))?,
            );
            if crc32c(&frame[..crc_pos]) != stored {
                return Err(invalid("catalog journal checksum mismatch"));
            }
            if sequence > snapshot_seq {
                if applied.checked_add(1) != Some(sequence) {
                    return Err(invalid("catalog journal is missing a committed prefix"));
                }
                apply_journal_op(
                    op,
                    sequence,
                    &frame[JOURNAL_HEADER_LEN..crc_pos],
                    &mut entries,
                    &mut ordered,
                    &mut live,
                    &mut payload_bytes,
                )?;
                applied = sequence;
            }
            previous = Some(sequence);
            offset = end;
        }
        let deleted = ObjectTombstoneLog::decode_readonly(tombstones)?;
        let mut identity = CanonicalEncoder::new();
        identity.text("fss.pack.readonly_catalog_observation.v1");
        identity.bool(snapshot.is_some());
        if let Some(snapshot) = snapshot {
            identity.digest(ContentDigest::sha256(snapshot));
        }
        identity.digest(ContentDigest::sha256(journal));
        identity.digest(ContentDigest::sha256(tombstones));
        Ok(Self {
            entries,
            deleted,
            digest: ContentDigest::sha256(&identity.finish()),
        })
    }

    /// Exact bytes of this catalog/deletion observation, for final revalidation.
    #[must_use]
    pub const fn observation_digest(&self) -> ContentDigest {
        self.digest
    }

    /// A retained root descriptor and its current publication/deletion state.
    #[must_use]
    pub fn get_root(&self, root_id: &str) -> Option<&CatalogRootEntry> {
        self.entries.get(root_id)
    }

    /// Permanent deletion authority for a payload, independent of surviving physical bytes.
    #[must_use]
    pub fn deletion_reason(&self, digest: ContentDigest) -> Option<ContentDigest> {
        self.deleted.get(&digest.bytes()).copied()
    }
}

fn invalid(detail: &str) -> PackError {
    PackError::CorruptCatalog {
        detail: detail.to_owned(),
    }
}
