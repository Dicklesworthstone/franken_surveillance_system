#![forbid(unsafe_code)]
//! Read-only evidence from an excluded writer. The original namespace remains
//! part of every record identity. A restored archive never opens a spool.

use std::fmt;
use std::fs::File;

use super::*;
use crate::spool::SPOOL_OBJECT_HEADER_LEN;

const DOMAIN: &str = "fss.archived_effect_journal.v1";
type Result<T> = std::result::Result<T, EffectPersistenceError>;

/// A complete inert journal, including its original physical commitment.
/// No path, lock handle, grant or append mechanism is transported.
#[derive(Clone, Eq, PartialEq)]
pub struct ArchivedEffectJournal {
    namespace: ContentDigest,
    records: Arc<[Vec<u8>]>,
    roots: Arc<[ContentDigest]>,
    source_bytes: u64,
}

impl fmt::Debug for ArchivedEffectJournal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArchivedEffectJournal")
            .field("head", &self.head())
            .field("source_bytes", &self.source_bytes)
            .finish_non_exhaustive()
    }
}

fn invalid(message: &'static str) -> EffectPersistenceError {
    EffectPersistenceError::InvalidHistory(message)
}

fn exact_count(io: &dyn SpoolIo, path: &Path, expected: usize) -> Result<()> {
    let mut entries = io.read_dir(path).map_err(storage)?;
    for _ in 0..expected {
        io.next_dir_entry(&mut entries)
            .ok_or_else(|| invalid("missing archive entry"))?
            .map_err(storage)?;
    }
    if io.next_dir_entry(&mut entries).is_some() {
        return Err(invalid("unexpected archive entry"));
    }
    Ok(())
}

impl ArchivedEffectJournal {
    /// Read under the caller's exclusive writer lock. Verify the handle identity,
    /// every retained marker, exact framing, and every canonical predecessor.
    /// The caller must hold the lock through publication and recheck this value.
    pub fn capture_locked(
        root: &Path,
        lock: &File,
        io: &dyn SpoolIo,
        limits: EffectJournalLimits,
    ) -> Result<Self> {
        let spool = limits.spool_limits()?;
        let identities = inspect_layout(io, root)?;
        let namespace = namespace_binding(root, &identities)?;
        let held = lock.metadata().map_err(storage)?;
        let held_id = FileIdentity::from_metadata(&held).map_err(storage)?;
        if held.len() != 0 || !identities.contains(&(root.join(SPOOL_LOCK_FILE), held_id)) {
            return Err(invalid("wrong effect journal lock"));
        }
        exact_count(io, root, 4)?;
        exact_count(io, &root.join(SPOOL_STAGING_DIR), 0)?;
        let mut listing = io
            .read_dir(&root.join(SPOOL_OBJECTS_DIR))
            .map_err(storage)?;
        let markers = root.join(SPOOL_HOLDS_DIR);
        let mut ordered = BTreeMap::new();
        let mut source_bytes = 0_u64;
        while let Some(entry) = io.next_dir_entry(&mut listing) {
            if ordered.len() >= limits.max_records {
                return Err(EffectPersistenceError::Capacity);
            }
            let entry = entry.map_err(storage)?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| invalid("foreign journal name"))?;
            let digest = ContentDigest::parse(format!("sha256:{name}"))
                .map_err(|_| invalid("foreign journal entry"))?;
            let marker = io.symlink_metadata(&markers.join(&name)).map_err(storage)?;
            let meta = io.symlink_metadata(&entry.path()).map_err(storage)?;
            if !marker.is_file() || marker.len() != 0 || !meta.is_file() {
                return Err(invalid("invalid archive marker or object"));
            }
            source_bytes = source_bytes
                .checked_add(meta.len())
                .filter(|n| *n <= limits.max_read_bytes && *n <= limits.max_total_bytes)
                .ok_or(EffectPersistenceError::Capacity)?;
            let payload = crate::read_verified_payload(root, digest, spool.max_object_bytes, io)
                .map_err(storage)?;
            if meta.len() != (payload.len() + SPOOL_OBJECT_HEADER_LEN) as u64 {
                return Err(invalid("archive object length changed"));
            }
            let record = decode_record(&payload, limits.max_record_bytes)?;
            if record.namespace != namespace
                || ordered.insert(record.sequence, (digest, record)).is_some()
            {
                return Err(invalid("foreign namespace or duplicate journal sequence"));
            }
        }
        exact_count(io, &markers, ordered.len())?;
        verify_identities(io, &identities)?;
        let mut records = Vec::with_capacity(ordered.len());
        let mut roots = Vec::with_capacity(ordered.len());
        for (sequence, (digest, record)) in ordered {
            if sequence != roots.len() as u64 + 1 || record.previous != roots.last().copied() {
                return Err(invalid("missing archive predecessor"));
            }
            records.push(record.payload);
            roots.push(digest);
        }
        if roots.is_empty() {
            return Err(invalid("missing archive bootstrap"));
        }
        Ok(Self {
            namespace,
            records: records.into(),
            roots: roots.into(),
            source_bytes,
        })
    }

    /// Verify the entire independent pin history and exact terminal target.
    /// A journal ahead of its keeper is unresolved and cannot be archived.
    pub fn verify_keeper(&self, keeper: &Self) -> Result<()> {
        if self.namespace == keeper.namespace {
            return Err(EffectPersistenceError::PinMismatch);
        }
        let header = self
            .records
            .first()
            .ok_or(EffectPersistenceError::PinMismatch)?;
        let anchor = keeper.head().ok_or(EffectPersistenceError::PinMismatch)?;
        let mut verified = JournalPinRetainer::reopen(
            Box::new(keeper.clone()),
            ContentDigest::sha256(header),
            anchor,
        )?;
        verified.verify_effect_history(self)?;
        if verified.retained_pin()? != self.head() {
            return Err(EffectPersistenceError::PinMismatch);
        }
        Ok(())
    }

    /// Original commitment, never a claim that a new directory has the same identity.
    pub const fn namespace_binding(&self) -> ContentDigest {
        self.namespace
    }

    /// Bytes in all committed source spool files, including their envelopes.
    pub const fn source_bytes(&self) -> u64 {
        self.source_bytes
    }

    /// Largest source file, including the spool header and optional predecessor.
    pub fn largest_source_file(&self) -> u64 {
        self.records
            .iter()
            .enumerate()
            .map(|(i, record)| {
                let overhead = RECORD_OVERHEAD - if i == 0 { 33 } else { 0 };
                (SPOOL_OBJECT_HEADER_LEN + overhead + record.len()) as u64
            })
            .max()
            .unwrap_or(0)
    }

    /// Write the original namespace once and retain every inner record in order.
    pub fn encode(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(DOMAIN);
        encoder.digest(self.namespace);
        encoder.u64(self.records.len() as u64);
        for record in self.records.iter() {
            encoder.bytes(record);
        }
        if let Some(root) = self.roots.last() {
            encoder.digest(*root);
        }
    }

    /// Recompute canonical outer records and their links before admitting history.
    pub fn decode(decoder: &mut CanonicalDecoder<'_>, limits: EffectJournalLimits) -> Result<Self> {
        limits.spool_limits()?;
        if decoder.text().map_err(storage)? != DOMAIN {
            return Err(invalid("wrong archive version"));
        }
        let namespace = decoder.digest().map_err(storage)?;
        validate_pin(EffectJournalPin {
            sequence: 1,
            root: namespace,
        })?;
        let count = decoder.u64().map_err(storage)?;
        if count == 0 || count > limits.max_records as u64 {
            return Err(EffectPersistenceError::Capacity);
        }
        let mut records = Vec::new();
        let mut roots = Vec::new();
        let mut source_bytes = 0_u64;
        for sequence in 1..=count {
            let record = decoder.bytes().map_err(storage)?;
            if record.len() > limits.max_record_bytes {
                return Err(EffectPersistenceError::Capacity);
            }
            let bytes = encode_record(sequence, roots.last().copied(), namespace, record)?;
            source_bytes = source_bytes
                .checked_add((SPOOL_OBJECT_HEADER_LEN + bytes.len()) as u64)
                .filter(|n| *n <= limits.max_total_bytes && *n <= limits.max_read_bytes)
                .ok_or(EffectPersistenceError::Capacity)?;
            roots.push(ContentDigest::sha256(&bytes));
            records.push(record.to_vec());
        }
        if roots.last() != Some(&decoder.digest().map_err(storage)?) {
            return Err(EffectPersistenceError::PinMismatch);
        }
        Ok(Self {
            namespace,
            records: records.into(),
            roots: roots.into(),
            source_bytes,
        })
    }
}

impl EffectJournalStore for ArchivedEffectJournal {
    fn head(&self) -> Option<EffectJournalPin> {
        self.roots.last().map(|&root| EffectJournalPin {
            sequence: self.roots.len() as u64,
            root,
        })
    }
    fn records(&self) -> &[Vec<u8>] {
        &self.records
    }
    fn contains(&self, pin: EffectJournalPin) -> bool {
        pin.sequence
            .checked_sub(1)
            .and_then(|i| usize::try_from(i).ok())
            .and_then(|i| self.roots.get(i))
            == Some(&pin.root)
    }
    fn reserve_capacity(&mut self, _: usize, _: usize) -> Result<()> {
        Err(invalid("immutable archive"))
    }
    fn append(&mut self, _: Option<EffectJournalPin>, _: &[u8]) -> Result<EffectJournalPin> {
        Err(invalid("immutable archive"))
    }
}
