#![forbid(unsafe_code)]
//! Receipt, snapshot, and IPC `ForwardBatchWriter` types for [`crate::storage::StorageEngine`].
//!
//! Semantic plane: `"authority"`.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use fss_core::{BatchId, CanonicalEncoder, ContentDigest, ErrorId, EvidenceDeltaBatch, ObjectId};
use fss_ipc::ActiveScrubStatus;
use fss_ledger::{ReceiptProofBudget, decode_batch};
use fss_pack::{CapacityPressure, PackScrubReport, PackStore, ScrubVerdict as PackScrubVerdict};
use fss_projection_store::{
    CombinerError, CommitCombiner, FootageAdapterKind, LedgerPackProjectionSink,
    MvccProjectionStore, ProjectionStore, ScrubVerdict as ProjectionScrubVerdict,
};

use crate::control::{ForwardBatchReceipt, ForwardBatchWriter};
use crate::error::DaemonError;
use crate::manifest::CameraAdapterKind;
use crate::storage::forward_requests::{ForwardRequestReservation, ForwardRequestStore};
use crate::storage::SourceCustodyHandle;
use fss_reference::deletion::{ReferenceDeletionAuthority, ReferenceDeletionPayloadResolver};

#[cfg(test)]
mod scrub_tests;

/// Receipt returned after one group-committed storage wave succeeds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StorageCommitReceipt {
    /// Committed canonical ledger sequence.
    pub commit_sequence: u64,
    /// Deterministic coalesced batch identifier.
    pub batch_id: BatchId,
    /// Committed authority state root.
    pub authority_root: ContentDigest,
    /// Committed history-chain root.
    pub history_root: ContentDigest,
    /// Canonical batch digest.
    pub batch_digest: ContentDigest,
    /// Optional ledger checkpoint failure after the canonical commit and projection succeeded.
    pub checkpoint_failure: Option<Arc<str>>,
    /// Optional projection snapshot failure after the canonical commit and projection succeeded.
    pub projection_snapshot_failure: Option<Arc<str>>,
    /// OS durability fsync barriers executed during this commit.
    pub fsyncs_executed: u64,
}

/// Summary emitted by [`crate::storage::StorageEngine::run_maintenance_tick`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MaintenanceTickReport {
    /// Current capacity watermark pressure.
    pub pressure: CapacityPressure,
    /// True when critical capacity is 100% pinned (`ERR-STORAGE-QUOTA-PINNED-001`).
    pub quota_pinned: bool,
    /// Bytes protected by active holds, obligations, events, or canonical replay history.
    pub pinned_bytes: u64,
    /// Configured total local ring capacity cap in bytes.
    pub cap_bytes: u64,
    /// Number of unheld imports tombstoned in this tick.
    pub evicted_imports: u64,
    /// Physical bytes reclaimed by online pack compaction in this tick.
    pub bytes_reclaimed: u64,
    /// Sealed packfiles rewritten or unlinked in this tick.
    pub packs_compacted: u64,
    /// Incremental background scrubber pass report, if any.
    pub scrub_report: Option<PackScrubReport>,
    /// IPC-facing scrub status derived from the pass.
    pub scrub_status: ActiveScrubStatus,
}

/// Final verified storage state emitted by [`crate::storage::StorageEngine::shutdown_and_flush`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StorageShutdownSummary {
    /// Final committed ledger sequence.
    pub head_commit_sequence: u64,
    /// Final history-chain root digest.
    pub history_root: ContentDigest,
    /// Final Merkle state root digest.
    pub state_root: ContentDigest,
    /// Whether a non-empty active packfile was sealed on shutdown.
    pub sealed_pack_on_shutdown: bool,
    /// Number of epoch segments independently verified by `verify_full_chain()`.
    pub verified_epochs: u64,
    /// Number of committed batches independently verified by `verify_full_chain()`.
    pub verified_batches: u64,
    /// Distinct live (including tombstoned) objects verified at head.
    pub verified_live_objects: u64,
    /// Serialized bytes written for the compacted `mvcc.snap`.
    pub projection_snapshot_bytes: usize,
}

/// Point-in-time read-only view of storage head and ring metrics.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StorageHeadSnapshot {
    /// Current committed sequence.
    pub commit_sequence: u64,
    /// Current history-chain root.
    pub history_root: ContentDigest,
    /// Current authority state root.
    pub state_root: ContentDigest,
    /// Cumulative on-disk `.fssp` packfile bytes.
    pub on_disk_pack_bytes: u64,
    /// Logical local ring occupancy, including protected canonical replay payloads.
    pub ring_used_bytes: u64,
    /// Configured ring capacity ceiling in bytes.
    pub ring_cap_bytes: u64,
    /// Current capacity pressure classification.
    pub pressure: CapacityPressure,
    /// True when 100%-pinned critical pressure paused new non-critical ingest.
    pub quota_pinned: bool,
    /// Latest incremental scrub status.
    pub scrub_status: ActiveScrubStatus,
}

pub(crate) struct CombinerForwardWriter {
    pub(crate) combiner: Arc<CommitCombiner<LedgerPackProjectionSink>>,
    pub(crate) forward_requests: Arc<ForwardRequestStore>,
    pub(crate) projection: Arc<MvccProjectionStore>,
    pub(crate) object_generations: Arc<Mutex<BTreeMap<ObjectId, u64>>>,
    pub(crate) retention_gate: Arc<Mutex<ReferenceDeletionAuthority>>,
    pub(crate) source_custody: SourceCustodyHandle,
    pub(crate) pack_store: Arc<PackStore>,
    pub(crate) quota_pinned: Arc<AtomicBool>,
    pub(crate) pinned_bytes: Arc<AtomicU64>,
    pub(crate) cap_bytes: u64,
}

/// Sealed result of one forwarding attempt, before durable retry permission is saved.
/// A pre-submit refusal proves only that this invocation cannot append later; the
/// same exact batch may already exist in history and must still be reconciled.
pub(crate) struct ForwardBatchFailure {
    error: DaemonError,
    definitely_not_appended: bool,
}

impl ForwardBatchFailure {
    fn before_submission(error: DaemonError) -> Self {
        Self {
            error,
            definitely_not_appended: true,
        }
    }

    fn uncertain(error: DaemonError) -> Self {
        Self {
            error,
            definitely_not_appended: false,
        }
    }

    pub(crate) fn from_combiner(error: CombinerError) -> Self {
        let definitely_not_appended = error.is_definitely_not_appended();
        Self {
            error: DaemonError::Combiner(error),
            definitely_not_appended,
        }
    }

    pub(crate) const fn is_definitely_not_appended(&self) -> bool {
        self.definitely_not_appended
    }

    fn into_error(self) -> DaemonError {
        self.error
    }
}

impl ForwardBatchWriter for CombinerForwardWriter {
    fn supports_durable_idempotency(&self) -> bool {
        true
    }

    fn forward_delta_batch_idempotent(
        &self,
        idempotency_key: ContentDigest,
        request_digest: ContentDigest,
        batch_bytes: &[u8],
    ) -> Result<ForwardBatchReceipt, DaemonError> {
        // Invalid wire bytes cannot have produced an effect and need no reservation.
        let batch = decode_batch(batch_bytes).map_err(|err| DaemonError::InvalidConfig {
            detail: format!("forwarded batch decode failed: {err}"),
        })?;
        // Enforce the payload binding here as well as in the IPC handler: direct
        // trait callers cannot pair an old caller digest with different batch bytes.
        let request_digest = forward_payload_binding(request_digest, batch_bytes)?;
        let claim = match self
            .forward_requests
            .reserve(idempotency_key, request_digest)?
        {
            ForwardRequestReservation::Completed(receipt) => {
                let head = self.projection.head_anchor();
                if receipt.commit_sequence > head.commit_sequence
                    || (receipt.commit_sequence == head.commit_sequence
                        && (receipt.history_root != head.history_root
                            || receipt.state_root != head.authority_root))
                {
                    return Err(DaemonError::Ipc(fss_ipc::IpcError::Refused {
                        request_id: 0,
                        error_id: ErrorId::parse("ERR-OP-RECONCILIATION-REQUIRED-001")?,
                        reason:
                            "forwarded completion is inconsistent with the current canonical head"
                                .to_owned(),
                        retryable: false,
                    }));
                }
                // Even an older saved completion must belong to this canonical history.
                // Batch identity and state alone cannot distinguish two histories that
                // applied the same deltas under different earlier batch identities.
                let proven = self
                    .combiner
                    .receipt_for_exact_batch(&batch, ReceiptProofBudget::default())?;
                if !proven.is_some_and(|proof| {
                    proof.receipt.sequence == receipt.commit_sequence
                        && proof.receipt.history_root == receipt.history_root
                        && proof.receipt.anchor.state_root == receipt.state_root
                }) {
                    return Err(DaemonError::Ipc(fss_ipc::IpcError::Refused {
                        request_id: 0,
                        error_id: ErrorId::parse("ERR-OP-RECONCILIATION-REQUIRED-001")?,
                        reason: "forwarded completion has no exact receipt in the verified canonical history"
                            .to_owned(),
                        retryable: false,
                    }));
                }
                return Ok(receipt);
            }
            ForwardRequestReservation::Pending => {
                // Observe only: an existing claim never permits another append. Prove
                // the exact original batch in retained history through the current head,
                // with bounded work and a matching fully published projection.
                let Some(receipt) =
                    self.reconcile_forwarded_receipt(idempotency_key, request_digest, &batch)?
                else {
                    return Err(DaemonError::Ipc(fss_ipc::IpcError::Refused {
                        request_id: 0,
                        error_id: ErrorId::parse("ERR-OP-RECONCILIATION-REQUIRED-001")?,
                        reason: "pending forwarded request has no exact receipt in the verified canonical history; reconcile its outcome before retry"
                            .to_owned(),
                        retryable: false,
                    }));
                };
                return Ok(receipt);
            }
            ForwardRequestReservation::Fresh(claim) => claim,
        };
        // A previous invocation (or a different request key) may already have committed
        // these exact bytes. Reconcile before every fresh attempt, including one enabled
        // by a durable rejection, rather than repeatedly refusing its now-stale basis.
        let attempt =
            match self.reconcile_forwarded_receipt(idempotency_key, request_digest, &batch) {
                Ok(Some(receipt)) => return Ok(receipt),
                Ok(None) => self.submit_forwarded_batch(&batch),
                // Reconciliation never enqueues or appends. A later retry must repeat its
                // exact proof before dispatch; neither a read failure nor this marker can
                // bypass missing history, a publication gap or a partial completion record.
                Err(error) => Err(ForwardBatchFailure::before_submission(error)),
            };
        let (commit_sequence, history_root, state_root) = match attempt {
            Ok(receipt) => receipt,
            Err(failure) => {
                if failure.is_definitely_not_appended() {
                    // Only the unique owner of this immutable reservation can publish
                    // its terminal rejection. A write/sync failure leaves Pending and
                    // must never be advertised to IPC clients as permission to retry.
                    claim.reject_before_append(&failure)?;
                    return Err(DaemonError::ForwardBatchNotAppended {
                        source: Box::new(failure.into_error()),
                    });
                }
                return Err(failure.into_error());
            }
        };
        let receipt = ForwardBatchReceipt {
            commit_sequence,
            history_root,
            state_root,
            replayed: false,
        };
        self.forward_requests
            .complete(idempotency_key, request_digest, receipt)?;
        Ok(receipt)
    }

    fn forward_delta_batch(
        &self,
        batch_bytes: &[u8],
    ) -> Result<(u64, ContentDigest, ContentDigest), DaemonError> {
        let batch = decode_batch(batch_bytes).map_err(|err| DaemonError::InvalidConfig {
            detail: format!("forwarded batch decode failed: {err}"),
        })?;
        self.submit_forwarded_batch(&batch)
            .map_err(ForwardBatchFailure::into_error)
    }
}

impl CombinerForwardWriter {
    fn reconcile_forwarded_receipt(
        &self,
        idempotency_key: ContentDigest,
        request_digest: ContentDigest,
        batch: &EvidenceDeltaBatch,
    ) -> Result<Option<ForwardBatchReceipt>, DaemonError> {
        let Some(proof) = self
            .combiner
            .receipt_for_exact_batch(batch, ReceiptProofBudget::default())?
        else {
            return Ok(None);
        };
        let receipt = ForwardBatchReceipt {
            commit_sequence: proof.receipt.sequence,
            history_root: proof.receipt.history_root,
            state_root: proof.receipt.anchor.state_root,
            replayed: false,
        };
        {
            let mut generations =
                self.object_generations
                    .lock()
                    .map_err(|_| DaemonError::LockPoisoned {
                        component: "object_generations",
                    })?;
            // A newer commit may follow the immutable receipt proof. Catch up the
            // local generation cache without ever lowering a newer generation.
            for delta in &batch.deltas {
                generations
                    .entry(delta.object_id.clone())
                    .and_modify(|generation| *generation = (*generation).max(delta.new_generation))
                    .or_insert(delta.new_generation);
            }
        }
        self.forward_requests
            .complete(idempotency_key, request_digest, receipt)?;
        Ok(Some(ForwardBatchReceipt {
            replayed: true,
            ..receipt
        }))
    }

    fn submit_forwarded_batch(
        &self,
        batch: &EvidenceDeltaBatch,
    ) -> Result<(u64, ContentDigest, ContentDigest), ForwardBatchFailure> {
        let mut deletions = self.retention_gate.lock().map_err(|_| {
            ForwardBatchFailure::before_submission(DaemonError::LockPoisoned {
                component: "retention_gate",
            })
        })?;
        // Keep native hold/tombstone admission. Reference headers, parts and completion
        // earn the same quota exception only after their complete canonical proof succeeds.
        let native_retention_control = batch.deltas.iter().all(|delta| {
            matches!(
                delta.family.as_str(),
                fss_projection_store::FAMILY_EVIDENCE_HOLD
                    | fss_projection_store::FAMILY_DELETION_TOMBSTONE
            )
        });
        let quota_refusal = || DaemonError::StorageQuotaPinned {
            pinned_bytes: self.pinned_bytes.load(Ordering::Acquire),
            cap_bytes: self.cap_bytes,
        };
        let receipt = if ReferenceDeletionAuthority::is_candidate(batch) {
            let prepared = crate::storage::reference_deletions::prepare(
                &mut deletions,
                batch,
                &self.pack_store,
            )
            .map_err(|_| {
                ForwardBatchFailure::before_submission(DaemonError::Combiner(
                    CombinerError::InvalidProposal(
                        "reference deletion proposal did not pass canonical proof",
                    ),
                ))
            })?;
            if !prepared.matches_batch(batch) {
                return Err(ForwardBatchFailure::before_submission(
                    CombinerError::InvalidProposal(
                        "reference deletion proof differs from the forwarded batch",
                    )
                    .into(),
                ));
            }
            if self.quota_pinned.load(Ordering::Acquire)
                && !native_retention_control
                && !prepared.is_reference_control()
            {
                return Err(ForwardBatchFailure::before_submission(quota_refusal()));
            }
            // Revoke already admitted work before canonical deletion can become durable.
            let custody_mutation = self.source_custody.begin();
            let submission = if prepared.is_reference_control() {
                let native = crate::storage::reference_deletions::ForwardDeletionPayloads::new(
                    &self.pack_store,
                );
                let resolver = ReferenceDeletionPayloadResolver::from_prepared(&native, &prepared);
                // The queue owns only this exact batch's bounded projected rows. The sink
                // still checks its original physical closure, basis and complete successor.
                self.combiner
                    .submit_exact_batch_with_resolver(batch.clone(), &resolver)
            } else {
                // Native-only FSPP candidates keep their ordinary payload and read semantics.
                self.combiner.submit_exact_batch(batch.clone())
            };
            match submission {
                Ok(receipt) => {
                    prepared.commit_after_success(&receipt).map_err(|_| {
                        ForwardBatchFailure::uncertain(DaemonError::Combiner(CombinerError::SinkFailure(
                            "reference deletion receipt mismatch; reconcile canonical history before publication"
                                .to_owned(),
                        )))
                    })?;
                    custody_mutation.settle();
                    receipt
                }
                Err(error) => {
                    if error.is_definitely_not_appended() {
                        // A phase-proven refusal leaves committed deletion authority intact.
                        // Dropping the prospective token cannot expose any candidate state.
                        drop(prepared);
                        custody_mutation.settle();
                    } else {
                        // Every other failure may follow canonical append. Keep the gate
                        // held while latching refusal, so publication cannot miss denial.
                        prepared.invalidate_after_uncertain_append();
                    }
                    return Err(ForwardBatchFailure::from_combiner(error));
                }
            }
        } else {
            if self.quota_pinned.load(Ordering::Acquire) && !native_retention_control {
                return Err(ForwardBatchFailure::before_submission(quota_refusal()));
            }
            // The producer's cached mask barrier may advance on a later tick. Revoke its
            // exact privacy proof at canonical submission, before that cache can lag.
            let custody_mutation = batch.deltas.iter().any(|delta| {
                delta.family == fss_projection_store::FAMILY_PRIVACY_MASK_POLICY
                    || delta.family == fss_projection_store::FAMILY_DELETION_TOMBSTONE
            }).then(|| self.source_custody.begin());
            match self.combiner.submit_exact_batch(batch.clone()) {
                Ok(receipt) => {
                    if let Some(mutation) = custody_mutation {
                        mutation.settle();
                    }
                    receipt
                }
                Err(error) => {
                    if error.is_definitely_not_appended()
                        && let Some(mutation) = custody_mutation
                    {
                        mutation.settle();
                    }
                    // An unresolved append poisons on drop, even if its error is retryable
                    // elsewhere. Reconciliation never revives this owner's old tokens.
                    return Err(ForwardBatchFailure::from_combiner(error));
                }
            }
        };
        // The gate covers preparation, append, projection and installation of deletion
        // authority. Ordinary epochs allocate no prospective deletion history.
        if let Ok(mut gens) = self.object_generations.lock() {
            for delta in &batch.deltas {
                gens.entry(delta.object_id.clone())
                    .and_modify(|current| *current = (*current).max(delta.new_generation))
                    .or_insert(delta.new_generation);
            }
        }
        Ok((
            receipt.commit_sequence,
            receipt.history_root,
            receipt.authority_root,
        ))
    }
}

pub(crate) fn forward_payload_binding(
    request_digest: ContentDigest,
    batch_bytes: &[u8],
) -> Result<ContentDigest, DaemonError> {
    let mut binding = CanonicalEncoder::new();
    binding.text("fss.canonical.v1");
    binding.text("fss.daemon.forwarded_payload_binding.v1");
    binding.digest(request_digest);
    binding.digest(ContentDigest::sha256(batch_bytes));
    Ok(ContentDigest::sha256(&binding.finish_checked()?))
}

pub(crate) const fn map_footage_adapter(adapter: CameraAdapterKind) -> FootageAdapterKind {
    match adapter {
        CameraAdapterKind::Rtsp | CameraAdapterKind::RtspHevc | CameraAdapterKind::Synthetic => {
            FootageAdapterKind::Rtsp
        }
        CameraAdapterKind::Tutk => FootageAdapterKind::Tutk,
        CameraAdapterKind::UniFiProtect | CameraAdapterKind::OnvifHttp => FootageAdapterKind::Http,
    }
}

pub(crate) const fn map_scrub_verdict(verdict: PackScrubVerdict) -> ProjectionScrubVerdict {
    match verdict {
        PackScrubVerdict::Clean => ProjectionScrubVerdict::Clean,
        PackScrubVerdict::Degraded => ProjectionScrubVerdict::Degraded,
        PackScrubVerdict::Failed => ProjectionScrubVerdict::Failed,
    }
}

pub(crate) fn scrub_report_to_ipc_status(report: &PackScrubReport) -> ActiveScrubStatus {
    if report.verdict == PackScrubVerdict::Failed {
        let error_id =
            ErrorId::parse("ERR-DAEMON-STORAGE-001").unwrap_or_else(|_| unreachable_err_id());
        return ActiveScrubStatus::Failed { error_id };
    }
    if report.total_sealed_packs == 0 {
        ActiveScrubStatus::Idle
    } else if report.cycle_completed && report.verdict == PackScrubVerdict::Clean {
        ActiveScrubStatus::Completed {
            checked_objects: report.verified_objects,
            anomalies_found: report.findings.len() as u64,
        }
    } else {
        ActiveScrubStatus::Running {
            checked_objects: report.verified_objects,
            total_objects: report.verified_objects.max(1),
        }
    }
}

fn unreachable_err_id() -> ErrorId {
    match ErrorId::parse("ERR-STORAGE-001") {
        Ok(id) => id,
        Err(_) => unreachable!("static fallback ErrorId 'ERR-STORAGE-001' is valid"),
    }
}

pub(crate) fn sanitize_object_part(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(48));
    for ch in raw.chars().take(48) {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "item".to_owned()
    } else {
        out
    }
}

pub(crate) use fss_reference::retained_source::native::coverage_object_id;
#[cfg(test)]
mod source_identity_tests {
    use std::collections::BTreeSet;

    use super::coverage_object_id;
    use fss_core::{ContractError, SensorId};

    #[test]
    fn coverage_identity_binds_the_complete_sensor_zone_pair_with_bounded_ids()
    -> Result<(), ContractError> {
        let ordinary = SensorId::parse("sensor:front-door")?;
        assert_eq!(
            coverage_object_id(&ordinary, "yard")?.as_str(),
            "obj:coverage:sensor_front-door:yard"
        );
        let long = "x".repeat(110);
        let pairs = [
            ("sensor:a".to_owned(), "b:c".to_owned()),
            ("sensor:a:b".to_owned(), "c".to_owned()),
            ("sensor:a".to_owned(), "b_c".to_owned()),
            ("sensor:a".to_owned(), "b/c".to_owned()),
            ("sensor:a".to_owned(), "b c".to_owned()),
            ("sensor:a".to_owned(), "".to_owned()),
            ("sensor_a".to_owned(), "b:c".to_owned()),
            (format!("sensor:{long}a"), format!("zone:{long}a")),
            (format!("sensor:{long}b"), format!("zone:{long}a")),
            (format!("sensor:{long}a"), format!("zone:{long}b")),
        ];
        let mut identities = BTreeSet::new();
        for (raw_sensor, zone) in pairs {
            let sensor = SensorId::parse(raw_sensor)?;
            let id = coverage_object_id(&sensor, &zone)?;
            assert!(
                identities.insert(id.as_str().to_owned()),
                "aliased coverage pair"
            );
            assert!(id.as_str().len() <= 128);
        }
        Ok(())
    }
}
