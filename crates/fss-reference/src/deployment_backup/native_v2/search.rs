#![forbid(unsafe_code)]
//! Certify a stopped daemon's search projection by replaying committed events.
//! No cache byte is admitted as a document, grant or source of truth.

use std::collections::BTreeSet;
use std::path::Path;

use fss_core::LedgerAnchor;
use fss_object::SpoolIo;
use fss_projection_store::{FAMILY_EVENT_REVISION, ProjectionRecordPayload};
use fss_search::dbsp_provenance::{
    DbspSearchIndex, LIVE_SEARCH_CHECKPOINT_FILE, LIVE_SEARCH_DEFAULT_MODEL_GEN,
    LIVE_SEARCH_DELTAS_FILE, SearchDeltaBatch, SearchDeltaOp,
    durable::{checkpoint_position, encode_checkpoint, encode_delta_frame},
    event_revision_to_search_ops, live_search_dir,
};

use super::{BackupError, BackupLimits, NativeReplay, ReadIo, Result, WriteTree, regular};

/// Verified twice under the source writer locks, never carried in a bundle.
#[derive(PartialEq, Eq)]
pub(super) struct Source {
    checkpoint: Vec<u8>,
    deltas: Option<Vec<u8>>,
}

impl Source {
    pub(super) fn read(path: &Path, limits: BackupLimits, io: &ReadIo<'_>) -> Result<Self> {
        let mut entries = SpoolIo::read_dir(io, path)?;
        let mut checkpoint = None;
        let mut deltas = None;
        let mut remaining = limits.max_total_bytes.min(limits.max_journal_bytes as u64);
        while let Some(entry) = SpoolIo::next_dir_entry(io, &mut entries) {
            io.check()?;
            let entry = entry?;
            regular(&SpoolIo::symlink_metadata(io, &entry.path())?)?;
            let target = match entry.file_name().to_str() {
                Some(LIVE_SEARCH_CHECKPOINT_FILE) if checkpoint.is_none() => &mut checkpoint,
                Some(LIVE_SEARCH_DELTAS_FILE) if deltas.is_none() => &mut deltas,
                _ => return Err(BackupError::Unsupported("search_entry")),
            };
            let bytes = io.read_exact(&entry.path(), remaining.min(limits.max_file_bytes))?;
            remaining -= bytes.len() as u64;
            *target = Some(bytes);
        }
        Ok(Self {
            checkpoint: checkpoint
                .ok_or(BackupError::RecoveryRequired("missing_search_checkpoint"))?,
            deltas,
        })
    }

    pub(super) fn cost(&self) -> (usize, u64) {
        (
            1 + usize::from(self.deltas.is_some()),
            self.checkpoint.len() as u64 + self.deltas.as_ref().map_or(0, |d| d.len() as u64),
        )
    }
}

/// A checked derived store with no physical writer state. Rebinding is allowed only
/// across the restore fence, which adds no events or search policy changes.
pub(in crate::deployment_backup) struct Rebuilt(DbspSearchIndex);

impl Rebuilt {
    fn bind(&mut self, anchor: &LedgerAnchor) {
        self.0
            .bind_anchor_metadata(anchor.commit_sequence, anchor.state_root, 1, 1);
    }

    fn bytes(&self, limits: BackupLimits) -> Result<Vec<u8>> {
        let bytes =
            encode_checkpoint(&self.0).map_err(|_| BackupError::Limit("search_checkpoint"))?;
        if bytes.len() as u64 > limits.max_file_bytes || bytes.len() > limits.max_journal_bytes {
            return Err(BackupError::Limit("search_checkpoint"));
        }
        Ok(bytes)
    }

    pub(in crate::deployment_backup) fn publish(
        mut self,
        anchor: &LedgerAnchor,
        root: &Path,
        writer: &WriteTree,
        io: &ReadIo<'_>,
        limits: BackupLimits,
        gate: &dyn Fn() -> Result<()>,
    ) -> Result<()> {
        gate()?;
        self.bind(anchor);
        let bytes = self.bytes(limits)?;
        let directory = live_search_dir(root);
        let path = directory.join(LIVE_SEARCH_CHECKPOINT_FILE);
        writer.write_new(&path, &bytes, gate)?;
        if io.read_owned(&mut writer.open_read(&path)?, bytes.len() as u64)? != bytes {
            return Err(BackupError::Changed);
        }
        gate()
    }
}

impl NativeReplay<'_> {
    pub(super) fn rebuild(&self, source: Option<&Source>, io: &ReadIo<'_>) -> Result<Rebuilt> {
        let head = &self.ledger.head_anchor;
        let (high_water, frame_count) = match source {
            Some(cache) => checkpoint_position(&cache.checkpoint)
                .map_err(|_| BackupError::Corrupt("search_checkpoint"))?,
            None => (head.commit_sequence, 0),
        };
        let coordinate = self
            .ledger
            .batches
            .iter()
            .find(|b| b.new_anchor.commit_sequence == high_water)
            .ok_or(BackupError::Corrupt("search_high_water"))?;
        let mut frames = source.and_then(|s| s.deltas.as_deref()).unwrap_or_default();
        if source.is_some_and(|s| s.deltas.is_some()) != (frame_count > 0) {
            return Err(BackupError::Corrupt("search_deltas"));
        }

        // A cold restart may have folded earlier frames into a checkpoint. Only the
        // exact suffix after that rebuild can be present in the current delta file.
        let events = self.ledger.batches.iter().flat_map(|batch| {
            batch
                .deltas
                .iter()
                .filter(|d| d.family == FAMILY_EVENT_REVISION)
                .map(|d| (&batch.new_anchor, d))
        });
        let event_count = events.clone().count() as u64;
        let folded = event_count
            .checked_sub(frame_count)
            .ok_or(BackupError::Corrupt("search_deltas"))?;
        let mut rebuilt = Rebuilt(DbspSearchIndex::new(LIVE_SEARCH_DEFAULT_MODEL_GEN));
        let mut retractions = BTreeSet::new();
        let mut remaining = self.limits.max_journal_bytes;
        let mut read =
            |digest| self.metadata(digest, self.limits.max_journal_bytes, &mut remaining, io);
        for (offset, (anchor, delta)) in events.enumerate() {
            io.check()?;
            if anchor.commit_sequence > high_water {
                return Err(BackupError::RecoveryRequired("search_lag"));
            }
            let ProjectionRecordPayload::EventRevision(row) =
                ProjectionRecordPayload::decode_bytes(&read(delta.payload_digest)?)
                    .map_err(|_| BackupError::Corrupt("search_revision"))?
            else {
                return Err(BackupError::Corrupt("search_revision"));
            };
            let event = Self::event_body(&row, &read(row.event_root)?)?;
            for edge in &event.evidence {
                for digest in [Some(edge.digest), edge.capsule_digest]
                    .into_iter()
                    .flatten()
                {
                    if self.deleted.contains(&digest)
                        || self.catalog.deletion_reason(digest).is_some()
                    {
                        retractions.insert(digest);
                    }
                }
            }
            let batch = SearchDeltaBatch {
                anchor_seq: anchor.commit_sequence,
                ops: event_revision_to_search_ops(&event, LIVE_SEARCH_DEFAULT_MODEL_GEN),
            };
            if offset as u64 >= folded {
                let frame =
                    encode_delta_frame(offset as u64 - folded + 1, &batch, anchor.state_root, 1, 1)
                        .map_err(|_| BackupError::Corrupt("search_deltas"))?;
                frames = frames
                    .strip_prefix(frame.as_slice())
                    .ok_or(BackupError::Corrupt("search_deltas"))?;
            }
            rebuilt
                .0
                .apply_batch_strict(&batch, anchor.state_root, 1, 1, false)
                .map_err(|_| BackupError::RecoveryRequired("search_replay"))?;
        }
        if !frames.is_empty() {
            return Err(BackupError::Corrupt("search_deltas"));
        }
        // Apply authoritative retractions even if the source index predates them.
        // Equality below refuses any source that would need a privacy correction.
        if !retractions.is_empty() {
            let ops = retractions
                .into_iter()
                .map(|digest| SearchDeltaOp::RetractSource {
                    source_var: format!("ev:{}", digest.to_text()),
                    reason: "deletion_tombstone".to_owned(),
                })
                .collect();
            rebuilt
                .0
                .apply_batch(&SearchDeltaBatch {
                    anchor_seq: high_water,
                    ops,
                })
                .map_err(|_| BackupError::RecoveryRequired("search_retraction"))?;
        }
        io.check()?;
        rebuilt.bind(&coordinate.new_anchor);
        rebuilt.0.set_applied_frame_seq(frame_count);
        let expected = rebuilt.bytes(self.limits)?;
        if source.is_some_and(|s| expected != s.checkpoint) {
            return Err(BackupError::Corrupt("search_checkpoint"));
        }
        rebuilt.0.set_applied_frame_seq(0);
        rebuilt.bind(head);
        io.check()?;
        Ok(rebuilt)
    }
}
