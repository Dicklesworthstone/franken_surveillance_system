#![forbid(unsafe_code)]
//! Phase evidence distinguishes an exact refusal from a physically attempted append.

use fss_ledger::{AppendPhase, EpochAppendReconciliation, EpochLedgerError};
use fss_projection_store::ProjectionError;

use super::*;

#[test]
fn exact_invalid_proposal_is_refused_before_queueing_without_consuming_identity() -> TestResult {
    let dir = TempDir::new()?;
    let sink = open_sink(&dir)?;
    let valid = prepare(&sink, "invalid-before-queue")?;
    let projection = Arc::clone(sink.projection());
    let combiner = CommitCombiner::new(sink, CommitCombinerConfig::default())?;
    let mut invalid = valid.clone();
    invalid.batch_digest = ContentDigest::sha256(b"not the canonical digest");
    let error = combiner
        .submit_exact_batch(invalid)
        .err()
        .ok_or("bad digest accepted")?;
    assert!(error.is_definitely_not_appended());
    assert!(matches!(
        error,
        CombinerError::RejectedBeforeAppend { source }
            if matches!(source.as_ref(), CombinerError::InvalidProposal(_))
    ));
    assert_eq!(combiner.pending_len()?, 0);
    assert_eq!(combiner.stats()?.rounds_executed, 0);
    assert_eq!(projection.head_anchor().commit_sequence, 0);
    assert_eq!(combiner.submit_exact_batch(valid)?.commit_sequence, 1);
    Ok(())
}

#[test]
fn bounded_exact_queue_and_shutdown_refusals_are_known_not_appended() -> TestResult {
    let dir = TempDir::new()?;
    let sink = open_sink(&dir)?;
    let ordinary = prepare(&sink, "queue-owner")?;
    let waiting = prepare(&sink, "queue-waiter")?;
    let refused = prepare(&sink, "queue-refused")?;
    let (entered_tx, entered_rx) = mpsc::sync_channel(1);
    let (release_tx, release_rx) = mpsc::sync_channel(1);
    let combiner = Arc::new(CommitCombiner::new(
        GatedSink {
            inner: sink,
            entered: entered_tx,
            release: release_rx,
            gate_next: true,
        },
        CommitCombinerConfig {
            max_pending_proposals: 1,
            ..CommitCombinerConfig::default()
        },
    )?);
    let writer = Arc::clone(&combiner);
    let ordinary_task = thread::spawn(move || {
        writer
            .submit(proposal(&ordinary))
            .map_err(|error| error.to_string())
    });
    entered_rx.recv_timeout(Duration::from_secs(10))?;
    let writer = Arc::clone(&combiner);
    let waiting_task = thread::spawn(move || {
        writer
            .submit_exact_batch(waiting)
            .map_err(|error| (error.is_definitely_not_appended(), error.to_string()))
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    while combiner.pending_len()? == 0 {
        if Instant::now() >= deadline {
            return Err("exact queue waiter did not arrive".into());
        }
        thread::yield_now();
    }
    let error = combiner
        .submit_exact_batch(refused.clone())
        .err()
        .ok_or("full exact queue accepted another proposal")?;
    assert!(error.is_definitely_not_appended());
    assert!(matches!(
        error,
        CombinerError::RejectedBeforeAppend { source }
            if matches!(source.as_ref(), CombinerError::QueueFull { max_pending: 1 })
    ));
    release_tx.send(())?;
    assert_eq!(
        ordinary_task
            .join()
            .map_err(|_| "ordinary writer panicked")??
            .commit_sequence,
        1,
    );
    assert!(
        waiting_task
            .join()
            .map_err(|_| "exact waiter panicked")?
            .is_err_and(|(before_append, _)| before_append),
    );
    combiner.shutdown()?;
    let error = combiner
        .submit_exact_batch(refused)
        .err()
        .ok_or("shutdown exact queue accepted a proposal")?;
    assert!(error.is_definitely_not_appended());
    assert!(matches!(
        error,
        CombinerError::RejectedBeforeAppend { source }
            if matches!(source.as_ref(), CombinerError::Shutdown)
    ));
    let combiner = Arc::try_unwrap(combiner).map_err(|_| "combiner still shared")?;
    assert_eq!(combiner.into_sink()?.inner.ledger().commit_sequence(), 1);
    Ok(())
}

#[test]
fn physical_commit_sync_failure_stays_uncertain_and_retains_exact_reconciliation() -> TestResult {
    let dir = TempDir::new()?;
    let sink = open_sink(&dir)?;
    let batch = prepare(&sink, "commit-sync-fault")?;
    let (mut ledger, packs, projection) = sink.into_parts();
    ledger.fail_journal_after_phase(AppendPhase::CommitSync);
    let combiner = CommitCombiner::new(
        LedgerPackProjectionSink::new(ledger, packs, Arc::clone(&projection)),
        CommitCombinerConfig::default(),
    )?;
    let error = combiner
        .submit_exact_batch(batch.clone())
        .err()
        .ok_or("injected commit-sync failure was not returned")?;
    assert!(!error.is_definitely_not_appended());
    assert!(matches!(
        error,
        CombinerError::Ledger(EpochLedgerError::AppendIndeterminate {
            phase: AppendPhase::CommitSync,
            ..
        })
    ));
    assert_eq!(projection.head_anchor().commit_sequence, 0);
    let (mut ledger, _packs, _projection) = combiner.into_sink()?.into_parts();
    let EpochAppendReconciliation::Committed(receipt) =
        ledger.reconcile_pending(IncompleteTailPolicy::Reject)?
    else {
        return Err("complete physical append lost its committed reconciliation".into());
    };
    assert_eq!(receipt.batch_id, batch.batch_id);
    assert_eq!(receipt.batch_digest, batch.batch_digest);
    assert_eq!(receipt.anchor, batch.new_anchor);
    assert_eq!(ledger.read_batches_range(1, 1)?, vec![batch]);
    assert_eq!(ledger.verify_full_chain()?.batches_verified, 1);
    Ok(())
}

/// A sink may report any error after its successful physical write. The combiner cannot
/// reinterpret its raw projection error as evidence that this attempt never appended.
struct LostReceiptSink(LedgerPackProjectionSink);

impl CommitSink for LostReceiptSink {
    fn current_object_generation(&self, object: &ObjectId) -> Option<u64> {
        self.0.current_object_generation(object)
    }

    fn commit_exact_batch(
        &mut self,
        batch: EvidenceDeltaBatch,
    ) -> Result<SinkCommitOutcome, CombinerError> {
        self.0.commit_exact_batch(batch)?;
        Err(CombinerError::Projection(ProjectionError::LockPoisoned))
    }

    fn commit_coalesced_wave(
        &mut self,
        batch_id: BatchId,
        objects: &[OwnedPackObject],
        deltas: Vec<EvidenceDelta>,
        children: Vec<ContentDigest>,
    ) -> Result<SinkCommitOutcome, CombinerError> {
        self.0
            .commit_coalesced_wave(batch_id, objects, deltas, children)
    }
}

#[test]
fn raw_sink_failure_after_real_commit_never_becomes_preappend_refusal() -> TestResult {
    let dir = TempDir::new()?;
    let sink = open_sink(&dir)?;
    let batch = prepare(&sink, "lost-exact-receipt")?;
    let projection = Arc::clone(sink.projection());
    let combiner = CommitCombiner::new(LostReceiptSink(sink), CommitCombinerConfig::default())?;
    let error = combiner
        .submit_exact_batch(batch.clone())
        .err()
        .ok_or("lost-receipt sink did not return its injected failure")?;
    assert!(!error.is_definitely_not_appended());
    assert!(matches!(
        error,
        CombinerError::Projection(ProjectionError::LockPoisoned)
    ));
    assert_eq!(projection.head_anchor().commit_sequence, 1);
    assert_eq!(
        projection.head_anchor().high_water_digest,
        batch.batch_digest
    );
    let sink = combiner.into_sink()?.0;
    assert_eq!(sink.ledger().read_batches_range(1, 1)?, vec![batch]);
    assert_eq!(sink.ledger().verify_full_chain()?.batches_verified, 1);
    Ok(())
}
