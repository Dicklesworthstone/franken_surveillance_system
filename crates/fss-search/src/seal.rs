#![forbid(unsafe_code)]
//! PUB-SEARCH-001. The returned root is the only activation handle.
//! Directory contents, partial writes and successful child writes grant no visibility.
use super::{Access, Error, Generation, Ledger, MAX_BLOCKS, Visibility};
use fss_core::{CanonicalDecoder, CanonicalEncoder, ContentDigest};
use fss_ledger::DerivedHighWaterState;
use fss_object::{SpoolError, SpoolObjectState, StagingSpool};

const ROOT: &str = "fss.search.root.v1";
const MAX_ROOT: usize = 32 << 10;

fn read_verified(spool: &StagingSpool, id: ContentDigest, cap: usize) -> Result<Vec<u8>, Error> {
    if spool.state(id) != Some(SpoolObjectState::Verified) {
        return Err(Error::Unavailable);
    }
    spool.read_bounded(id, cap).map_err(|e| match e {
        SpoolError::ReadBudgetExceeded { .. } => Error::Budget,
        _ => Error::Unavailable,
    })
}

fn write_failure(error: SpoolError) -> Error {
    match error {
        SpoolError::ObjectCountLimit { .. }
        | SpoolError::ByteQuotaExceeded { .. }
        | SpoolError::ObjectTooLarge { .. }
        | SpoolError::ReadBudgetExceeded { .. } => Error::Budget,
        SpoolError::Corrupt { .. }
        | SpoolError::DigestMismatch { .. }
        | SpoolError::DigestCollision(_) => Error::Quarantined,
        SpoolError::Missing(_) => Error::Unavailable,
        _ => Error::Indeterminate,
    }
}

impl Generation {
    // Review against current bytes even when an older in-memory snapshot survived
    // a storage fault. Spool reads rehash against each immutable content handle.
    pub(super) fn verify_closure(
        &self,
        access: Access<'_>,
        spool: &StagingSpool,
        root: ContentDigest,
    ) -> Result<(), Error> {
        access.poll()?;
        if read_verified(spool, root, MAX_ROOT)? != self.manifest()? {
            return Err(Error::Quarantined);
        }
        for block in &self.blocks {
            access.poll()?;
            if read_verified(spool, block.digest, block.wire.len())? != block.wire {
                return Err(Error::Quarantined);
            }
        }
        Ok(())
    }

    fn manifest(&self) -> Result<Vec<u8>, Error> {
        let mut e = CanonicalEncoder::new();
        e.text(ROOT);
        e.bytes(
            &self
                .water
                .to_canonical_bytes()
                .map_err(|_| Error::Quarantined)?,
        );
        for block in &self.blocks {
            e.digest(block.digest);
        }
        e.finish_checked().map_err(|_| Error::Budget)
    }

    /// Seal the indexed prefix at an explicitly observed ledger head. A lagging
    /// prefix can be sealed to relieve backpressure, but remains a lagging prefix.
    /// Use a dedicated caller-authorized spool. Retain the returned root separately.
    pub fn seal(
        &self,
        ledger: &Ledger,
        access: Access<'_>,
        expected_head: ContentDigest,
        spool: &mut StagingSpool,
    ) -> Result<(Self, ContentDigest), Error> {
        self.validate(ledger, access)?;
        if expected_head != ledger.head_history_root() {
            return Err(Error::Stale);
        }
        // Merge by concatenating the ordered child handles. Older blocks may
        // have disappeared since the last seal, so reverify them before activation.
        for (index, block) in self.blocks.iter().enumerate() {
            access.poll()?;
            if index >= self.sealed {
                spool
                    .stage(block.digest, &block.wire)
                    .map_err(write_failure)?;
            }
            access.poll()?;
            if spool
                .indexed_payload_len(block.digest)
                .map_err(write_failure)?
                != block.wire.len() as u64
            {
                return Err(Error::Quarantined);
            }
            spool.verify(block.digest).map_err(write_failure)?;
        }
        let manifest = self.manifest()?;
        self.validate(ledger, access)?;
        let root = spool.stage_bytes(&manifest).map_err(write_failure)?.digest;
        access.poll()?;
        spool.verify(root).map_err(write_failure)?;
        self.validate(ledger, access)?;
        let mut sealed = self.clone();
        sealed.sealed = sealed.blocks.len();
        sealed.visibility = Visibility::Sealed(root);
        Ok((sealed, root))
    }

    /// Verify an independently pinned seal against canonical history on restart.
    /// Open the spool with verified recovery. Staged-only objects cannot activate.
    /// Reproject each batch and compare the complete block wire. Untrusted posting
    /// offsets are never interpreted as array indices. Replay any suffix with advance.
    pub fn reopen(
        ledger: &Ledger,
        access: Access<'_>,
        root: ContentDigest,
        spool: &StagingSpool,
    ) -> Result<Self, Error> {
        let mut current = Self::empty(ledger, access)?;
        let manifest = read_verified(spool, root, MAX_ROOT)?;
        let mut decoder = CanonicalDecoder::new(&manifest);
        if decoder.text().map_err(|_| Error::Quarantined)? != ROOT {
            return Err(Error::Incompatible);
        }
        let water = DerivedHighWaterState::from_canonical_bytes(
            decoder.bytes().map_err(|_| Error::Quarantined)?,
        )
        .map_err(|_| Error::Quarantined)?;
        if water.generation() != current.water.generation() {
            return Err(Error::Unauthorized);
        }
        let count = water.cursor().sequence();
        if count > MAX_BLOCKS as u64 || water.is_corrupted() {
            return Err(Error::Quarantined);
        }
        if ledger.replay_cursor_at(count).as_ref() != Ok(water.cursor()) {
            return Err(Error::Stale);
        }
        for _ in 0..count {
            let expected = decoder.digest().map_err(|_| Error::Quarantined)?;
            current = current.advance(ledger, access)?;
            let block = current.blocks.last().ok_or(Error::Quarantined)?;
            if block.digest != expected {
                return Err(Error::Quarantined);
            }
            access.poll()?;
            let stored = read_verified(spool, expected, block.wire.len())?;
            if stored != block.wire {
                return Err(Error::Quarantined);
            }
            current.sealed += 1;
        }
        decoder.ensure_finished().map_err(|_| Error::Quarantined)?;
        if current.water != water || current.manifest()? != manifest {
            return Err(Error::Quarantined);
        }
        current.validate(ledger, access)?;
        current.visibility = Visibility::Sealed(root);
        Ok(current)
    }
}
