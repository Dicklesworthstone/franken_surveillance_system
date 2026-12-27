#![forbid(unsafe_code)]
//! RC-177. A measured restart must open the exact checkpoint and snapshot
//! produced just before the writers were dropped. Receipts omit local paths.

use std::fs::File;
use std::io::Write;

use fss_core::ContentDigest;
use fss_ledger::{CheckpointSummary, MerkleEpochLedger};
use fss_projection_store::{
    MvccProjectionStore, ProjectionAnchor, ProjectionRecoveryMode, ProjectionStore,
};

use super::{TestResult, scale_run::Producer};

pub(super) struct Log {
    producer: Producer,
    output: File,
}

impl Log {
    pub(super) fn open(producer: &Producer) -> TestResult<Self> {
        Ok(Self {
            producer: producer.clone(),
            output: File::create_new(producer.directory.join("scale_restarts.jsonl"))?,
        })
    }

    pub(super) fn record(&mut self, measurement: &str, rows: &mut Vec<u8>) -> TestResult {
        let line = self.producer.bind(measurement);
        writeln!(self.output, "{line}")?;
        self.output.sync_data()?;
        writeln!(rows, "{line}")?;
        Ok(())
    }
}

pub(super) struct Expected {
    pub commits: u64,
    pub checkpoint: CheckpointSummary,
    pub snapshot_bytes: usize,
    pub anchor: ProjectionAnchor,
    pub state: ContentDigest,
}

impl Expected {
    fn head(&self) -> String {
        format!(
            concat!(
                "{{\"sequence\":{},\"authority_root\":\"{}\",\"history_root\":\"{}\",",
                "\"head_batch\":\"{}\",\"state_digest\":\"{}\",\"checkpoint_bytes\":{},",
                "\"snapshot_bytes\":{},\"epoch_id\":{},\"epoch_offset\":{}}}"
            ),
            self.anchor.commit_sequence,
            self.anchor.authority_root,
            self.anchor.history_root,
            self.anchor.high_water_digest,
            self.state,
            self.checkpoint.file_bytes,
            self.snapshot_bytes,
            self.checkpoint.epoch_id,
            self.checkpoint.epoch_byte_offset,
        )
    }

    pub(super) fn commitment(&self, rows: &[u8]) -> String {
        format!(
            "{{\"head\":{},\"samples_digest\":\"{}\"}}",
            self.head(),
            ContentDigest::sha256(rows)
        )
    }

    pub(super) fn verify(
        &self,
        ordinal: usize,
        ledger: &MerkleEpochLedger,
        store: &MvccProjectionStore,
        times_ns: [u64; 3],
    ) -> TestResult<String> {
        let report = ledger.recovery_summary();
        let cp = report
            .loaded_checkpoint
            .as_ref()
            .ok_or("missing checkpoint")?;
        assert!(cp == &self.checkpoint, "different checkpoint on reopen");
        assert_eq!(
            ledger.head_batch_digest(),
            Some(self.anchor.high_water_digest)
        );
        assert_eq!(ledger.history_root(), self.anchor.history_root);
        assert_eq!(ledger.state_root(), self.anchor.authority_root);
        assert_eq!(cp.commit_sequence, self.anchor.commit_sequence);
        assert_eq!(cp.history_root, self.anchor.history_root);
        assert_eq!(cp.merkle_state_root, self.anchor.authority_root);
        assert_eq!(report.replayed_tail_batches, 0);
        assert!(report.truncated_tail_quarantine.is_none());
        assert!(report.quarantined_checkpoints.is_empty());

        let recovered = store.recovery_report();
        assert_eq!(recovered.mode, ProjectionRecoveryMode::LoadedCurrent);
        assert!(recovered.rebuild_reason.is_none());
        assert_eq!(
            recovered.loaded_snapshot_seq,
            Some(self.anchor.commit_sequence)
        );
        assert_eq!(recovered.replayed_wal_frames, 0);
        assert_eq!(recovered.replayed_ledger_batches, 0);
        assert!(recovered.quarantined_files.is_empty());
        assert_eq!(recovered.head_anchor, self.anchor);
        assert_eq!(store.head_anchor(), self.anchor);
        assert_eq!(store.snapshot_latest().state_digest(), self.state);

        let [ledger_ns, mvcc_ns, total_ns] = times_ns;
        assert!(ledger_ns > 0 && mvcc_ns > 0 && total_ns >= ledger_ns + mvcc_ns);
        Ok(format!(
            concat!(
                "{{\"schema\":\"fss.scale_restart.v1\",\"commits\":{},\"ordinal\":{},",
                "\"head\":{},\"recovery\":\"loaded_current\",\"tail_batches\":{},",
                "\"wal_frames\":{},\"catch_up\":{},\"quarantines\":0,",
                "\"merkle_ns\":{},\"mvcc_ns\":{},\"total_ns\":{}}}"
            ),
            self.commits,
            ordinal,
            self.head(),
            report.replayed_tail_batches,
            recovered.replayed_wal_frames,
            recovered.replayed_ledger_batches,
            ledger_ns,
            mvcc_ns,
            total_ns
        ))
    }
}
