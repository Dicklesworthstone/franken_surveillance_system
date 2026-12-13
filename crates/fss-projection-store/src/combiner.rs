#![forbid(unsafe_code)]
//! Deterministic flat-combining commit coalescer ([`CommitCombiner`]).
//!
//! Concurrent camera/pipeline writer threads submit [`CommitProposal`]s into a bounded queue.
//! A single caller-elected combiner thread drains queued proposals for each round with zero
//! background/detached threads, canonically sorts them by `(sensor_scope, request_digest)`, and
//! executes one atomic group-commit pipeline:
//! 1. 1 `PackStore::append_batch` (1 pack `fsync`)
//! 2. 1 `MerkleEpochLedger::append_batch` (1 epoch `fsync`)
//! 3. 1 `MvccProjectionStore::apply_delta_batch` (atomic MVCC head advance)

mod types;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use fss_core::{
    BatchId, CanonicalEncoder, ContentDigest, EvidenceDeltaBatch, LedgerAnchor, ObjectId,
    RegionTree,
};
use fss_ledger::{
    CombiningRoundOutcome, CommitCombinerError, CommitIntent, CommitReceipt,
    ConflictSnapshotSource, DeterministicCommitCombiner, MAX_ORACLE_CHILDREN_PER_BATCH,
    ReceiptProofBudget, SsiSinkCommitReceipt, VerifiedBatchReceipt, genesis_history_root_v2,
};
use fss_runtime::authority::AuthorityCx;

use crate::error::CombinerError;
use crate::payloads::PayloadResolver;
use crate::schema::PROJECTION_COALESCED_BATCH_DOMAIN;
use types::ResolvedExactProjection;

pub use types::{
    CoalescedCommitReceipt, CommitCombinerConfig, CommitCombinerStats, CommitProposal, CommitSink,
    DEFAULT_MAX_BATCH_PROPOSALS, DEFAULT_MAX_DELTAS_PER_BATCH, DEFAULT_MAX_OBJECTS_PER_BATCH,
    DEFAULT_MAX_PENDING_PROPOSALS, LedgerPackProjectionSink, OwnedPackObject,
    PublishedCanonicalBatch, PublishedCanonicalBatchSet, SinkCommitOutcome,
};

struct PendingSubmission {
    proposal: Mutex<Option<CommitProposal>>,
    exact_batch: Option<EvidenceDeltaBatch>,
    exact_projection: Option<ResolvedExactProjection>,
    cancelled: Option<Arc<AtomicBool>>,
    outcome: Mutex<Option<Result<CoalescedCommitReceipt, CombinerError>>>,
    ready: Condvar,
}

impl PendingSubmission {
    fn new(
        proposal: CommitProposal,
        exact_batch: Option<EvidenceDeltaBatch>,
        exact_projection: Option<ResolvedExactProjection>,
        cancelled: Option<Arc<AtomicBool>>,
    ) -> Self {
        Self {
            proposal: Mutex::new(Some(proposal)),
            exact_batch,
            exact_projection,
            cancelled,
            outcome: Mutex::new(None),
            ready: Condvar::new(),
        }
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
    }

    fn complete(&self, res: Result<CoalescedCommitReceipt, CombinerError>) {
        if let Ok(mut guard) = self.outcome.lock() {
            *guard = Some(res);
            self.ready.notify_all();
        }
    }

    /// Complete an entry that has not reached the sink's append phase.
    fn reject_before_append(&self, error: CombinerError) {
        self.complete(Err(if self.exact_batch.is_some() {
            error.rejected_before_append()
        } else {
            error
        }));
    }

    fn wait(&self) -> Result<CoalescedCommitReceipt, CombinerError> {
        let mut guard = self
            .outcome
            .lock()
            .map_err(|_| CombinerError::LockPoisoned)?;
        while guard.is_none() {
            guard = self
                .ready
                .wait(guard)
                .map_err(|_| CombinerError::LockPoisoned)?;
        }
        guard.take().unwrap_or(Err(CombinerError::LockPoisoned))
    }
}

struct QueueState {
    combiner_active: bool,
    shutting_down: bool,
    pending: VecDeque<Arc<PendingSubmission>>,
    rounds_executed: u64,
    proposals_committed: u64,
    fsyncs_executed: u64,
}

struct SsiCombinerGuard<'a, S: CommitSink> {
    combiner: &'a CommitCombiner<S>,
}

impl<S: CommitSink> Drop for SsiCombinerGuard<'_, S> {
    fn drop(&mut self) {
        let has_pending = match self.combiner.queue.lock() {
            Ok(mut state) => {
                if state.pending.is_empty() {
                    state.combiner_active = false;
                    self.combiner.queue_idle.notify_all();
                    false
                } else {
                    true
                }
            }
            Err(_) => false,
        };
        if has_pending {
            self.combiner.run_combiner_loop();
        }
    }
}

/// Caller-elected deterministic flat-combining commit coalescer with zero background threads.
pub struct CommitCombiner<S: CommitSink> {
    config: CommitCombinerConfig,
    queue: Mutex<QueueState>,
    queue_idle: Condvar,
    sink: Mutex<S>,
}

impl<S: CommitSink> CommitCombiner<S> {
    /// Creates a new [`CommitCombiner`] owning `sink`.
    pub fn new(sink: S, config: CommitCombinerConfig) -> Result<Self, CombinerError> {
        config.validate()?;
        Ok(Self {
            config,
            queue: Mutex::new(QueueState {
                combiner_active: false,
                shutting_down: false,
                pending: VecDeque::new(),
                rounds_executed: 0,
                proposals_committed: 0,
                fsyncs_executed: 0,
            }),
            queue_idle: Condvar::new(),
            sink: Mutex::new(sink),
        })
    }

    /// Submits `proposal` into the bounded flat-combining collector and waits for its deterministic
    /// [`CoalescedCommitReceipt`].
    pub fn submit(
        &self,
        proposal: CommitProposal,
    ) -> Result<CoalescedCommitReceipt, CombinerError> {
        self.submit_internal(proposal, None, None, None)
    }

    /// Commits an already prepared canonical batch without rebasing, renaming, or coalescing it.
    ///
    /// The batch occupies an exclusive wave in the same bounded queue as ordinary proposals.
    /// The sink validates its exact basis and successor while holding the commit mutex.
    /// All referenced pack objects must already be durable; unsupported sinks fail closed.
    pub fn submit_exact_batch(
        &self,
        batch: EvidenceDeltaBatch,
    ) -> Result<CoalescedCommitReceipt, CombinerError> {
        let proposal = self
            .exact_proposal(&batch)
            .map_err(CombinerError::rejected_before_append)?;
        self.submit_internal(proposal, None, Some(batch), None)
    }

    /// Commits an unchanged exact batch using its owner's verified metadata interpretation.
    ///
    /// The borrowed resolver must authenticate the original payloads and any semantic bridge.
    /// Only this bounded batch's projected rows are captured; the resolver itself never enters
    /// the queue. Exact delta identity, source-byte totals and canonical encoding totals are
    /// checked before admission. Under the commit mutex, the sink still verifies every original
    /// payload, witness and child and validates the projected successor before appending.
    pub fn submit_exact_batch_with_resolver(
        &self,
        batch: EvidenceDeltaBatch,
        resolver: &dyn PayloadResolver,
    ) -> Result<CoalescedCommitReceipt, CombinerError> {
        let proposal = self
            .exact_proposal(&batch)
            .map_err(CombinerError::rejected_before_append)?;
        let projection =
            ResolvedExactProjection::capture(&batch, resolver, self.config.max_deltas_per_batch)
                .map_err(CombinerError::rejected_before_append)?;
        self.submit_internal(proposal, None, Some(batch), Some(projection))
    }

    fn exact_proposal(&self, batch: &EvidenceDeltaBatch) -> Result<CommitProposal, CombinerError> {
        if batch.deltas.len() > self.config.max_deltas_per_batch {
            return Err(CombinerError::InvalidProposal(
                "exact batch deltas exceed max_deltas_per_batch",
            ));
        }
        if batch.children.len() > MAX_ORACLE_CHILDREN_PER_BATCH {
            return Err(CombinerError::InvalidProposal(
                "exact batch children exceed MAX_ORACLE_CHILDREN_PER_BATCH",
            ));
        }
        if !batch.is_canonically_ordered() || batch.computed_digest() != batch.batch_digest {
            return Err(CombinerError::InvalidProposal(
                "exact batch must be canonical with its original valid digest",
            ));
        }
        let proposal = CommitProposal {
            request_digest: batch.batch_digest,
            sensor_scope: "canonical:exact".to_owned(),
            objects: Vec::new(),
            deltas: batch.deltas.clone(),
            batch_id_prefix: "exact".to_owned(),
        };
        proposal.validate()?;
        Ok(proposal)
    }

    /// Submits `proposal` with an explicit cooperative cancellation flag checked before queueing
    /// and before commit execution.
    pub fn submit_with_cancel(
        &self,
        proposal: CommitProposal,
        cancel_flag: Arc<AtomicBool>,
    ) -> Result<CoalescedCommitReceipt, CombinerError> {
        if cancel_flag.load(Ordering::Acquire) {
            return Err(CombinerError::Cancelled);
        }
        self.submit_internal(proposal, Some(cancel_flag), None, None)
    }

    /// Submits `proposal` after explicitly verifying that the caller's [`AuthorityCx`] is not
    /// cancelled on `tree`.
    pub fn submit_with_authority(
        &self,
        cx: &AuthorityCx,
        tree: &RegionTree,
        proposal: CommitProposal,
    ) -> Result<CoalescedCommitReceipt, CombinerError> {
        let cancelled = cx
            .is_cancel_requested(tree)
            .map_err(|err| CombinerError::SinkFailure(err.to_string()))?;
        if cancelled {
            return Err(CombinerError::Cancelled);
        }
        self.submit_internal(proposal, None, None, None)
    }

    /// Observes an exact fully published head receipt under the same lock as commit admission.
    ///
    /// This method never queues or appends a write. Historical, absent, and unsupported
    /// candidates return `None`; incomplete publication or invalid bytes return an error.
    pub fn receipt_for_exact_head(
        &self,
        batch: &EvidenceDeltaBatch,
    ) -> Result<Option<CommitReceipt>, CombinerError> {
        if batch.deltas.len() > self.config.max_deltas_per_batch
            || batch.children.len() > MAX_ORACLE_CHILDREN_PER_BATCH
        {
            return Err(CombinerError::InvalidProposal(
                "receipt candidate exceeds canonical batch bounds",
            ));
        }
        if !batch.is_canonically_ordered() || batch.computed_digest() != batch.batch_digest {
            return Err(CombinerError::InvalidProposal(
                "receipt candidate must be canonical with its original valid digest",
            ));
        }
        let sink = self.sink.lock().map_err(|_| CombinerError::LockPoisoned)?;
        sink.receipt_for_exact_head(batch)
    }

    /// Proves an exact retained canonical receipt under the commit admission lock.
    ///
    /// Current-head proofs perform no disk reads. Historical proofs verify a bounded
    /// canonical suffix through the current fully published head. Missing evidence,
    /// exhausted budgets, corruption, or publication gaps never permit another append.
    pub fn receipt_for_exact_batch(
        &self,
        batch: &EvidenceDeltaBatch,
        budget: ReceiptProofBudget,
    ) -> Result<Option<VerifiedBatchReceipt>, CombinerError> {
        if batch.deltas.len() > self.config.max_deltas_per_batch
            || batch.children.len() > MAX_ORACLE_CHILDREN_PER_BATCH
        {
            return Err(CombinerError::InvalidProposal(
                "receipt candidate exceeds canonical batch bounds",
            ));
        }
        if !batch.is_canonically_ordered() || batch.computed_digest() != batch.batch_digest {
            return Err(CombinerError::InvalidProposal(
                "receipt candidate must be canonical with its original valid digest",
            ));
        }
        let sink = self.sink.lock().map_err(|_| CombinerError::LockPoisoned)?;
        sink.receipt_for_exact_batch(batch, budget)
    }

    /// Selects and proves an original canonical batch under the commit admission lock.
    ///
    /// Target selection and history verification consume one cumulative read/work budget.
    /// The returned projection head and current revisions are captured before releasing
    /// the sink lock, so an old batch cannot masquerade as a currently active import.
    /// No append, repair, queue admission, or telemetry mutation is performed.
    pub fn verified_batch_at(
        &self,
        sequence: u64,
        budget: ReceiptProofBudget,
    ) -> Result<Option<PublishedCanonicalBatch>, CombinerError> {
        let sink = self.sink.lock().map_err(|_| CombinerError::LockPoisoned)?;
        sink.verified_batch_at(sequence, budget)
    }

    /// Selects original batches with one bounded suffix proof under the sink lock.
    ///
    /// Every original receipt, the published head, and the current object revisions are
    /// captured together. The shared work budget is charged once, not once per selection.
    pub fn verified_batches_at(
        &self,
        sequences: &[u64],
        budget: ReceiptProofBudget,
    ) -> Result<Option<PublishedCanonicalBatchSet>, CombinerError> {
        let sink = self.sink.lock().map_err(|_| CombinerError::LockPoisoned)?;
        sink.verified_batches_at(sequences, budget)
    }

    /// Reads complete bounded canonical history at one fully materialized current head.
    /// This proves absence only within the complete returned history, never a partial page.
    pub fn verified_history(
        &self,
        budget: ReceiptProofBudget,
    ) -> Result<Option<PublishedCanonicalBatchSet>, CombinerError> {
        let sink = self.sink.lock().map_err(|_| CombinerError::LockPoisoned)?;
        sink.verified_history(budget)
    }

    /// Observes the held physical publication owner under the commit admission lock.
    ///
    /// Unsupported platforms and displaced owner paths return `None`. A caller must separately
    /// verify canonical history and materialized publication before using the owner as authority.
    pub fn current_store_pin(&self) -> Result<Option<ContentDigest>, CombinerError> {
        let sink = self.sink.lock().map_err(|_| CombinerError::LockPoisoned)?;
        Ok(sink.current_store_pin())
    }

    /// Executes a deterministic Serializable Snapshot Isolation (SSI) flat-combining round
    /// under the sink's serialization lock via [`DeterministicCommitCombiner`].
    ///
    /// Reads the complete verified canonical history at the current head, certifies all submitted
    /// [`CommitIntent`] positive/negative read witnesses, write-write generations, and mutual
    /// `rw`-antidependencies (`ConflictKind::SsiDangerousWriteSkew`), and atomically commits ONLY
    /// the certified winning batch (`PackStore` + `MerkleEpochLedger` + `MvccProjectionStore`).
    /// Conflicting or write-skewed intents are aborted with typed [`fss_ledger::ConflictWitness`]
    /// records without mutating durable state.
    pub fn submit_ssi_round(
        &self,
        ssi: &mut DeterministicCommitCombiner,
        intents: Vec<CommitIntent>,
        objects: &[OwnedPackObject],
        history_budget: ReceiptProofBudget,
        cancelled: bool,
    ) -> Result<CombiningRoundOutcome, CombinerError> {
        if cancelled {
            return Err(CombinerError::Cancelled);
        }
        {
            let mut state = self.queue.lock().map_err(|_| CombinerError::LockPoisoned)?;
            while state.combiner_active && !state.shutting_down {
                state = self
                    .queue_idle
                    .wait(state)
                    .map_err(|_| CombinerError::LockPoisoned)?;
            }
            if state.shutting_down {
                return Err(CombinerError::Shutdown);
            }
            state.combiner_active = true;
        }
        // Guard declared BEFORE `sink` so `sink` drops first on exit, then `_ssi_guard`
        // releases `combiner_active` (or drains any queued proposals) without deadlocking.
        let _ssi_guard = SsiCombinerGuard { combiner: self };
        let mut sink = self.sink.lock().map_err(|_| CombinerError::LockPoisoned)?;
        let view = match sink.verified_history(history_budget)? {
            Some(history) => SinkHistoryConflictView::from_published(&history)?,
            None => match sink.current_head_anchor_and_history() {
                Some((head_anchor, head_history_root)) if head_anchor.commit_sequence == 0 => {
                    SinkHistoryConflictView::at_genesis(head_anchor, head_history_root)
                }
                _ => {
                    return Err(CombinerError::SinkFailure(
                        "commit sink does not expose verified canonical history for SSI certification"
                            .to_owned(),
                    ));
                }
            },
        };
        let mut fsyncs_recorded = 0_u64;
        let mut wave_committed = false;

        let outcome = ssi
            .execute_round_with_sink(
                &view,
                intents,
                cancelled,
                |batch_id, all_deltas, all_children| {
                    if all_deltas.len() > self.config.max_deltas_per_batch {
                        return Err(CommitCombinerError::Ledger(
                            "ssi winning batch deltas exceed max_deltas_per_batch".to_owned(),
                        ));
                    }
                    let needed_digests: BTreeSet<ContentDigest> = all_deltas
                        .iter()
                        .map(|d| d.payload_digest)
                        .chain(all_children.iter().copied())
                        .collect();
                    let mut seen_digests = BTreeSet::new();
                    let winning_objects: Vec<OwnedPackObject> = objects
                        .iter()
                        .filter(|obj| {
                            let digest = obj
                                .expected_digest
                                .unwrap_or_else(|| ContentDigest::sha256(&obj.payload));
                            needed_digests.contains(&digest) && seen_digests.insert(digest)
                        })
                        .cloned()
                        .collect();
                    if winning_objects.len() > self.config.max_objects_per_batch {
                        return Err(CommitCombinerError::Ledger(
                            "ssi winning batch objects exceed max_objects_per_batch".to_owned(),
                        ));
                    }
                    let committed = sink
                        .commit_coalesced_wave(batch_id, &winning_objects, all_deltas, all_children)
                        .map_err(|err| CommitCombinerError::Ledger(err.to_string()))?;
                    fsyncs_recorded = committed.fsyncs_executed;
                    wave_committed = true;
                    let mut new_anchor = view.head_anchor();
                    new_anchor.commit_sequence = committed.commit_sequence;
                    new_anchor.state_root = committed.authority_root;
                    Ok(SsiSinkCommitReceipt {
                        sequence: committed.commit_sequence,
                        batch_id: committed.batch_id,
                        batch_digest: committed.batch_digest,
                        anchor: new_anchor,
                        history_root: committed.history_root,
                    })
                },
            )
            .map_err(|err| match err {
                CommitCombinerError::Cancelled => CombinerError::Cancelled,
                other => CombinerError::SinkFailure(other.to_string()),
            })?;

        if wave_committed && let Ok(mut state) = self.queue.lock() {
            let committed_intents = match &outcome {
                CombiningRoundOutcome::Committed { outcomes, .. } => outcomes
                    .values()
                    .filter(|o| matches!(o, fss_ledger::IntentOutcome::Committed(_)))
                    .count()
                    as u64,
                _ => 0,
            };
            state.rounds_executed = state.rounds_executed.saturating_add(1);
            state.proposals_committed = state
                .proposals_committed
                .saturating_add(committed_intents.max(1));
            state.fsyncs_executed = state.fsyncs_executed.saturating_add(fsyncs_recorded);
        }
        Ok(outcome)
    }

    /// Returns cumulative coalescing and fsync amortization telemetry.
    pub fn stats(&self) -> Result<CommitCombinerStats, CombinerError> {
        let state = self.queue.lock().map_err(|_| CombinerError::LockPoisoned)?;
        Ok(build_stats(&state))
    }

    /// Returns the instantaneous count of queued proposals waiting for the next combiner wave.
    pub fn pending_len(&self) -> Result<usize, CombinerError> {
        let state = self.queue.lock().map_err(|_| CombinerError::LockPoisoned)?;
        Ok(state.pending.len())
    }

    /// Transitions the combiner to shutdown, waits cleanly for any active combiner round to drain
    /// all already-admitted proposals, and returns final telemetry with zero orphan threads.
    pub fn shutdown(&self) -> Result<CommitCombinerStats, CombinerError> {
        let mut state = self.queue.lock().map_err(|_| CombinerError::LockPoisoned)?;
        state.shutting_down = true;
        while state.combiner_active || !state.pending.is_empty() {
            state = self
                .queue_idle
                .wait(state)
                .map_err(|_| CombinerError::LockPoisoned)?;
        }
        Ok(build_stats(&state))
    }

    /// Shuts down cleanly and returns ownership of the underlying [`CommitSink`].
    pub fn into_sink(self) -> Result<S, CombinerError> {
        let _ = self.shutdown()?;
        self.sink
            .into_inner()
            .map_err(|_| CombinerError::LockPoisoned)
    }

    fn submit_internal(
        &self,
        proposal: CommitProposal,
        cancel_flag: Option<Arc<AtomicBool>>,
        exact_batch: Option<EvidenceDeltaBatch>,
        exact_projection: Option<ResolvedExactProjection>,
    ) -> Result<CoalescedCommitReceipt, CombinerError> {
        let exact = exact_batch.is_some();
        let before_append = |error: CombinerError| {
            if exact {
                error.rejected_before_append()
            } else {
                error
            }
        };
        proposal.validate().map_err(before_append)?;
        if proposal.deltas.len() > self.config.max_deltas_per_batch {
            return Err(before_append(CombinerError::InvalidProposal(
                "proposal deltas exceed max_deltas_per_batch",
            )));
        }
        if proposal.objects.len() > self.config.max_objects_per_batch {
            return Err(before_append(CombinerError::InvalidProposal(
                "proposal objects exceed max_objects_per_batch",
            )));
        }

        let submission = Arc::new(PendingSubmission::new(
            proposal,
            exact_batch,
            exact_projection,
            cancel_flag,
        ));
        let became_combiner = {
            let mut state = self
                .queue
                .lock()
                .map_err(|_| before_append(CombinerError::LockPoisoned))?;
            if state.shutting_down {
                return Err(before_append(CombinerError::Shutdown));
            }
            if state.pending.len() >= self.config.max_pending_proposals {
                return Err(before_append(CombinerError::QueueFull {
                    max_pending: self.config.max_pending_proposals,
                }));
            }
            state.pending.push_back(Arc::clone(&submission));
            if !state.combiner_active {
                state.combiner_active = true;
                true
            } else {
                false
            }
        };

        if became_combiner {
            self.run_combiner_loop();
        }
        submission.wait()
    }

    fn run_combiner_loop(&self) {
        loop {
            let drained: Vec<Arc<PendingSubmission>> = {
                let Ok(mut state) = self.queue.lock() else {
                    return;
                };
                if state.pending.is_empty() {
                    state.combiner_active = false;
                    self.queue_idle.notify_all();
                    return;
                }
                let take = state.pending.len().min(self.config.max_batch_proposals);
                state.pending.drain(..take).collect()
            };

            let mut active = Vec::with_capacity(drained.len());
            for entry in drained {
                if entry.is_cancelled() {
                    entry.reject_before_append(CombinerError::Cancelled);
                    continue;
                }
                let maybe_prop = entry.proposal.lock().ok().and_then(|mut g| g.take());
                if let Some(prop) = maybe_prop {
                    active.push((entry, prop));
                } else {
                    entry.reject_before_append(CombinerError::LockPoisoned);
                }
            }

            if active.is_empty() {
                continue;
            }

            // Deterministic canonical sort independent of thread arrival order.
            active.sort_by(|(_, a), (_, b)| {
                a.sensor_scope
                    .cmp(&b.sensor_scope)
                    .then_with(|| a.request_digest.cmp(&b.request_digest))
                    .then_with(|| a.batch_id_prefix.cmp(&b.batch_id_prefix))
            });

            let mut deferred: Vec<(Arc<PendingSubmission>, CommitProposal)> = Vec::new();
            let mut wave: Vec<(Arc<PendingSubmission>, CommitProposal)> = Vec::new();
            let mut wave_objects_used = BTreeSet::new();
            let mut total_deltas = 0_usize;
            let mut total_objects = 0_usize;

            let round_outcome = {
                let Ok(mut sink) = self.sink.lock() else {
                    for (entry, _) in active {
                        entry.reject_before_append(CombinerError::LockPoisoned);
                    }
                    continue;
                };

                for (entry, prop) in active {
                    if let Err(err) = validate_proposal_against_sink(&*sink, &prop) {
                        entry.reject_before_append(err);
                        continue;
                    }
                    let collides = prop
                        .deltas
                        .iter()
                        .any(|d| wave_objects_used.contains(&d.object_id));
                    let exceeds_limits = !wave.is_empty()
                        && (total_deltas + prop.deltas.len() > self.config.max_deltas_per_batch
                            || total_objects + prop.objects.len()
                                > self.config.max_objects_per_batch);
                    // An exact successor cannot share its state root with unrelated deltas.
                    let requires_separate_wave = !wave.is_empty()
                        && (entry.exact_batch.is_some() || wave[0].0.exact_batch.is_some());
                    if collides || exceeds_limits || requires_separate_wave {
                        deferred.push((entry, prop));
                        continue;
                    }
                    for d in &prop.deltas {
                        wave_objects_used.insert(d.object_id.clone());
                    }
                    total_deltas += prop.deltas.len();
                    total_objects += prop.objects.len();
                    wave.push((entry, prop));
                }

                if wave.is_empty() {
                    None
                } else if let Some(batch) = wave[0].0.exact_batch.as_ref() {
                    Some(match wave[0].0.exact_projection.as_ref() {
                        Some(resolver) if resolver.matches_batch(batch) => {
                            sink.commit_exact_batch_with_resolver(batch.clone(), resolver)
                        }
                        Some(_) => Err(CombinerError::InvalidProposal(
                            "exact batch differs from its prepared projection",
                        )
                        .rejected_before_append()),
                        None => sink.commit_exact_batch(batch.clone()),
                    })
                } else {
                    match derive_coalesced_batch_id(&wave) {
                        Ok(batch_id) => {
                            let mut all_objects = Vec::with_capacity(total_objects);
                            let mut all_deltas = Vec::with_capacity(total_deltas);
                            let mut child_roots = Vec::with_capacity(total_deltas);
                            for (_, prop) in &wave {
                                all_objects.extend(prop.objects.iter().cloned());
                                for d in &prop.deltas {
                                    child_roots.push(d.payload_digest);
                                    all_deltas.push(d.clone());
                                }
                            }
                            Some(sink.commit_coalesced_wave(
                                batch_id,
                                &all_objects,
                                all_deltas,
                                child_roots,
                            ))
                        }
                        Err(err) => {
                            let msg = err.to_string();
                            for (entry, _) in wave.drain(..) {
                                entry.complete(Err(CombinerError::SinkFailure(msg.clone())));
                            }
                            None
                        }
                    }
                }
            };

            if !deferred.is_empty()
                && let Ok(mut state) = self.queue.lock()
            {
                for (entry, prop) in deferred.into_iter().rev() {
                    let stored = match entry.proposal.lock() {
                        Ok(mut slot) => {
                            *slot = Some(prop);
                            true
                        }
                        Err(_) => false,
                    };
                    if stored {
                        state.pending.push_front(entry);
                    } else {
                        entry.reject_before_append(CombinerError::LockPoisoned);
                    }
                }
            }

            if let Some(outcome) = round_outcome {
                match outcome {
                    Ok(committed) => {
                        let coalesced_count = wave.len();
                        if let Ok(mut state) = self.queue.lock() {
                            state.rounds_executed = state.rounds_executed.saturating_add(1);
                            state.proposals_committed = state
                                .proposals_committed
                                .saturating_add(coalesced_count as u64);
                            state.fsyncs_executed = state
                                .fsyncs_executed
                                .saturating_add(committed.fsyncs_executed);
                        }
                        for (pos, (entry, _)) in wave.into_iter().enumerate() {
                            entry.complete(Ok(CoalescedCommitReceipt {
                                commit_sequence: committed.commit_sequence,
                                batch_id: committed.batch_id.clone(),
                                authority_root: committed.authority_root,
                                history_root: committed.history_root,
                                batch_digest: committed.batch_digest,
                                coalesced_count,
                                fsyncs_executed: committed.fsyncs_executed,
                                proposal_position: pos,
                                checkpoint_failure: committed.checkpoint_failure.clone(),
                                projection_snapshot_failure: committed
                                    .projection_snapshot_failure
                                    .clone(),
                            }));
                        }
                    }
                    Err(error) if wave.len() == 1 && wave[0].0.exact_batch.is_some() => {
                        // An exact wave has one owner: preserve its phase evidence and typed
                        // failure instead of erasing either into a shared diagnostic string.
                        if let Some((entry, _)) = wave.pop() {
                            entry.complete(Err(error));
                        }
                    }
                    Err(CombinerError::CommittedProjectionFailed {
                        receipt,
                        checkpoint_failure,
                        source,
                    }) => {
                        for (entry, _) in wave {
                            entry.complete(Err(CombinerError::CommittedProjectionFailed {
                                receipt: Arc::clone(&receipt),
                                checkpoint_failure: checkpoint_failure.clone(),
                                source: Arc::clone(&source),
                            }));
                        }
                    }
                    Err(err) => {
                        let msg = err.to_string();
                        for (entry, _) in wave {
                            entry.complete(Err(CombinerError::SinkFailure(msg.clone())));
                        }
                    }
                }
            }
        }
    }
}

fn validate_proposal_against_sink<S: CommitSink>(
    sink: &S,
    proposal: &CommitProposal,
) -> Result<(), CombinerError> {
    for delta in &proposal.deltas {
        let committed = sink.current_object_generation(&delta.object_id);
        let valid = match committed {
            None => delta.prior_generation.is_none() && delta.new_generation == 1,
            Some(cur) => {
                delta.prior_generation == Some(cur)
                    && cur.checked_add(1) == Some(delta.new_generation)
            }
        };
        if !valid {
            return Err(CombinerError::GenerationConflict {
                object_id: delta.object_id.clone(),
                committed_generation: committed,
                prior_generation: delta.prior_generation,
                new_generation: delta.new_generation,
            });
        }
    }
    Ok(())
}

fn derive_coalesced_batch_id(
    wave: &[(Arc<PendingSubmission>, CommitProposal)],
) -> Result<BatchId, CombinerError> {
    let mut encoder = CanonicalEncoder::new();
    encoder.text("fss.canonical.v1");
    encoder.text(PROJECTION_COALESCED_BATCH_DOMAIN);
    encoder.u64(wave.len() as u64);
    for (_, prop) in wave {
        encoder.text(&prop.sensor_scope);
        encoder.digest(prop.request_digest);
        encoder.text(&prop.batch_id_prefix);
    }
    let digest = ContentDigest::sha256(&encoder.finish());
    let text = digest.to_text();
    let hex = text.split_once(':').map_or(text.as_str(), |(_, h)| h);
    let prefix = wave
        .first()
        .map_or("coalesced", |(_, p)| p.batch_id_prefix.as_str());
    let id_str = format!("{prefix}-{}", &hex[..24]);
    BatchId::parse(id_str).map_err(|err| CombinerError::SinkFailure(err.to_string()))
}

fn build_stats(state: &QueueState) -> CommitCombinerStats {
    let coalesced_commits = state
        .proposals_committed
        .saturating_sub(state.rounds_executed);
    let baseline_fsyncs = state.proposals_committed.saturating_mul(2);
    let fsyncs_saved = baseline_fsyncs.saturating_sub(state.fsyncs_executed);
    CommitCombinerStats {
        rounds_executed: state.rounds_executed,
        proposals_committed: state.proposals_committed,
        coalesced_commits,
        fsyncs_executed: state.fsyncs_executed,
        fsyncs_saved,
    }
}

struct SinkHistoryConflictView {
    head_anchor: LedgerAnchor,
    anchors: BTreeMap<u64, (LedgerAnchor, ContentDigest)>,
    object_history: BTreeMap<ObjectId, Vec<(u64, u64, ContentDigest)>>,
}

impl SinkHistoryConflictView {
    fn at_genesis(head_anchor: LedgerAnchor, head_history_root: ContentDigest) -> Self {
        let mut anchors = BTreeMap::new();
        anchors.insert(
            head_anchor.commit_sequence,
            (head_anchor.clone(), head_history_root),
        );
        Self {
            head_anchor,
            anchors,
            object_history: BTreeMap::new(),
        }
    }

    fn from_published(history: &PublishedCanonicalBatchSet) -> Result<Self, CombinerError> {
        let mut anchors = BTreeMap::new();
        let mut object_history: BTreeMap<ObjectId, Vec<(u64, u64, ContentDigest)>> =
            BTreeMap::new();
        if history.selection.batches.is_empty() {
            anchors.insert(
                history.selection.head_anchor.commit_sequence,
                (
                    history.selection.head_anchor.clone(),
                    history.selection.head_history_root,
                ),
            );
        } else {
            let genesis_anchor = history.selection.batches[0].0.basis_anchor.clone();
            let genesis_root = genesis_history_root_v2(&genesis_anchor)
                .map_err(|err| CombinerError::SinkFailure(err.to_string()))?;
            anchors.insert(
                genesis_anchor.commit_sequence,
                (genesis_anchor, genesis_root),
            );
            for (batch, receipt) in &history.selection.batches {
                anchors.insert(
                    receipt.sequence,
                    (receipt.anchor.clone(), receipt.history_root),
                );
                for delta in &batch.deltas {
                    object_history
                        .entry(delta.object_id.clone())
                        .or_default()
                        .push((receipt.sequence, delta.new_generation, delta.payload_digest));
                }
            }
        }
        Ok(Self {
            head_anchor: history.selection.head_anchor.clone(),
            anchors,
            object_history,
        })
    }
}

impl ConflictSnapshotSource for SinkHistoryConflictView {
    fn head_anchor(&self) -> LedgerAnchor {
        self.head_anchor.clone()
    }

    fn anchor_and_history_at(&self, sequence: u64) -> Option<(LedgerAnchor, ContentDigest)> {
        self.anchors.get(&sequence).cloned()
    }

    fn current_object_state(&self, object_id: &ObjectId) -> Option<(u64, u64, ContentDigest)> {
        self.object_history
            .get(object_id)
            .and_then(|hist| hist.last())
            .map(|&(seq, generation, dig)| (generation, seq, dig))
    }

    fn object_existed_at(&self, object_id: &ObjectId, at_seq: u64) -> bool {
        self.object_history
            .get(object_id)
            .is_some_and(|hist| hist.iter().any(|&(seq, _, _)| seq <= at_seq))
    }

    fn object_mutated_after(&self, object_id: &ObjectId, after_seq: u64) -> bool {
        self.object_history
            .get(object_id)
            .is_some_and(|hist| hist.iter().any(|&(seq, _, _)| seq > after_seq))
    }
}

#[cfg(test)]
mod ssi_combiner_bridge_tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU64;

    use fss_core::{
        CaptureInterval, Completeness, CoverageContinuity, CoverageStopReason, CoverageWitness,
        EvidenceDelta, ObjectId, ObjectRevision, Plane, SensorId, TimestampNs,
    };
    use fss_ledger::{
        ConflictKind, EpochLedgerConfig, IncompleteTailPolicy, IntentAuthorityContext,
        IntentOutcome, MerkleEpochLedger, NegativeWitness, PositiveWitness, SemanticWitness,
    };
    use fss_pack::{PACK_KIND_METADATA, PackConfig, PackStore};

    use crate::payloads::{ProjectionRecordPayload, SensorLivenessPayload};
    use crate::schema::{FAMILY_SENSOR_LIVENESS, SensorLivenessStatus};
    use crate::store::{MvccProjectionStore, ProjectionStoreConfig};

    static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("fss-rc17-ssi-{label}-{}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_liveness_delta(
        delta_id: &str,
        object_id: ObjectId,
        sensor: &str,
        prior_generation: Option<u64>,
        new_generation: u64,
        ts: i128,
    ) -> (OwnedPackObject, EvidenceDelta) {
        let payload = ProjectionRecordPayload::SensorLiveness(SensorLivenessPayload {
            sensor_id: SensorId::parse(sensor).unwrap(),
            state: SensorLivenessStatus::Online,
            last_seen_ns: TimestampNs(ts),
            observed_at_ns: TimestampNs(ts),
        });
        let bytes = payload.encode_bytes().unwrap();
        let digest = ContentDigest::sha256(&bytes);
        let obj = OwnedPackObject::with_digest(PACK_KIND_METADATA, 0, bytes, digest);
        let delta = EvidenceDelta {
            delta_id: delta_id.to_owned(),
            family: FAMILY_SENSOR_LIVENESS.to_owned(),
            object_id,
            prior_generation,
            new_generation,
            validity: CaptureInterval {
                earliest: TimestampNs(ts),
                latest: TimestampNs(ts + 1_000),
            },
            plane: Plane::Authority,
            payload_digest: digest,
            witness_digest: None,
            operation_id: None,
        };
        (obj, delta)
    }

    #[test]
    fn rc17_commit_combiner_ssi_detects_write_skew_between_hold_and_retention_delete() {
        let dir = temp_dir("write-skew");
        let pack = Arc::new(PackStore::open(dir.join("packs"), PackConfig::default()).unwrap());
        let ledger = MerkleEpochLedger::open(
            dir.join("ledger"),
            "site:rc17-ssi",
            EpochLedgerConfig::default(),
            IncompleteTailPolicy::Truncate,
        )
        .unwrap();
        let genesis = ledger.head_anchor().clone();
        let genesis_hist = ledger.history_root();
        let projection = Arc::new(
            MvccProjectionStore::open_empty(
                dir.join("mvcc"),
                &genesis,
                ProjectionStoreConfig::default(),
            )
            .unwrap(),
        );
        let sink =
            LedgerPackProjectionSink::new(ledger, Arc::clone(&pack), Arc::clone(&projection));
        let combiner = CommitCombiner::new(sink, CommitCombinerConfig::default()).unwrap();
        let mut ssi = DeterministicCommitCombiner::new();

        // Step 1: Seed initial objects obj_hold_guard & obj_pack_entry at commit_sequence = 1
        let obj_a = ObjectId::parse("object:evidence-hold:pack-01").unwrap();
        let obj_b = ObjectId::parse("object:retention-delete:pack-01").unwrap();
        let (pack_a1, delta_a1) =
            make_liveness_delta("seed-a", obj_a.clone(), "sensor:cam-a", None, 1, 1_000);
        let (pack_b1, delta_b1) =
            make_liveness_delta("seed-b", obj_b.clone(), "sensor:cam-b", None, 1, 1_000);
        let seed_intent = CommitIntent {
            intent_id: "intent:seed".to_owned(),
            basis_anchor: genesis.clone(),
            basis_history_root: genesis_hist,
            read_witnesses: Vec::new(),
            writes: vec![delta_a1.clone(), delta_b1.clone()],
            child_roots: vec![delta_a1.payload_digest, delta_b1.payload_digest],
            authority: IntentAuthorityContext::active(1, 1, [Plane::Authority]),
        };
        let seed_out = combiner
            .submit_ssi_round(
                &mut ssi,
                vec![seed_intent],
                &[pack_a1, pack_b1],
                ReceiptProofBudget::default(),
                false,
            )
            .unwrap();
        let (anchor_1, hist_1) = match seed_out {
            CombiningRoundOutcome::Committed {
                new_anchor,
                new_history_root,
                ..
            } => (new_anchor, new_history_root),
            other => panic!("expected seed Committed, got {other:?}"),
        };
        assert_eq!(anchor_1.commit_sequence, 1);

        // Step 2: Concurrent SSI write-skew race at anchor_1:
        //   - Intent 1 (legal-hold): reads obj_b (present gen 1), writes obj_a (gen 1 -> 2)
        //   - Intent 2 (retention-delete): reads obj_a (present gen 1), writes obj_b (gen 1 -> 2)
        // Disjoint write sets, mutual rw-antidependency -> SSI MUST commit exactly one winner
        // and abort the second with ConflictKind::SsiDangerousWriteSkew!
        let (pack_a2, delta_a2) =
            make_liveness_delta("hold-a2", obj_a.clone(), "sensor:cam-a", Some(1), 2, 2_000);
        let (pack_b2, delta_b2) =
            make_liveness_delta("del-b2", obj_b.clone(), "sensor:cam-b", Some(1), 2, 2_000);
        let rev_a1 = ObjectRevision {
            generation: 1,
            family: delta_a1.family.clone(),
            plane: delta_a1.plane,
            payload_digest: delta_a1.payload_digest,
            validity: delta_a1.validity,
        };
        let rev_b1 = ObjectRevision {
            generation: 1,
            family: delta_b1.family.clone(),
            plane: delta_b1.plane,
            payload_digest: delta_b1.payload_digest,
            validity: delta_b1.validity,
        };
        let read_b = SemanticWitness::Positive(
            PositiveWitness::seal(anchor_1.clone(), hist_1, obj_b.clone(), rev_b1, 1, None)
                .unwrap(),
        );
        let read_a = SemanticWitness::Positive(
            PositiveWitness::seal(anchor_1.clone(), hist_1, obj_a.clone(), rev_a1, 1, None)
                .unwrap(),
        );
        let hold_intent = CommitIntent {
            intent_id: "intent:legal-hold".to_owned(),
            basis_anchor: anchor_1.clone(),
            basis_history_root: hist_1,
            read_witnesses: vec![read_b],
            writes: vec![delta_a2.clone()],
            child_roots: vec![delta_a2.payload_digest],
            authority: IntentAuthorityContext::active(1, 1, [Plane::Authority]),
        };
        let delete_intent = CommitIntent {
            intent_id: "intent:retention-delete".to_owned(),
            basis_anchor: anchor_1.clone(),
            basis_history_root: hist_1,
            read_witnesses: vec![read_a],
            writes: vec![delta_b2.clone()],
            child_roots: vec![delta_b2.payload_digest],
            authority: IntentAuthorityContext::active(1, 1, [Plane::Authority]),
        };
        let race_out = combiner
            .submit_ssi_round(
                &mut ssi,
                vec![hold_intent.clone(), delete_intent.clone()],
                &[pack_a2, pack_b2],
                ReceiptProofBudget::default(),
                false,
            )
            .unwrap();
        let outcomes = match race_out {
            CombiningRoundOutcome::Committed {
                new_anchor,
                outcomes,
                ..
            } => {
                assert_eq!(new_anchor.commit_sequence, 2);
                outcomes
            }
            other => panic!("expected Committed with 1 winner + 1 SSI abort, got {other:?}"),
        };
        let committed_count = outcomes
            .values()
            .filter(|o| matches!(o, IntentOutcome::Committed(_)))
            .count();
        let rw_aborts: Vec<_> = outcomes
            .values()
            .filter(|o| {
                matches!(
                    o,
                    IntentOutcome::Aborted(w)
                        if matches!(
                            w.kind,
                            ConflictKind::PositiveReadStale | ConflictKind::SsiDangerousWriteSkew
                        ) && w.conflicting_intent_id.is_some()
                )
            })
            .collect();
        assert_eq!(committed_count, 1, "exactly one intent must commit");
        assert_eq!(
            rw_aborts.len(),
            1,
            "second concurrent intent must abort on rw-conflict with winning peer: {outcomes:?}"
        );

        // Step 2b: Replaying the winning intent returns IdempotentReplay without advancing sequence.
        let winning_id = outcomes
            .iter()
            .find_map(|(id, o)| matches!(o, IntentOutcome::Committed(_)).then_some(id.clone()))
            .unwrap();
        let replay_intent = if winning_id == "intent:legal-hold" {
            hold_intent
        } else {
            delete_intent
        };
        let replay_out = combiner
            .submit_ssi_round(
                &mut ssi,
                vec![replay_intent],
                &[],
                ReceiptProofBudget::default(),
                false,
            )
            .unwrap();
        match replay_out {
            CombiningRoundOutcome::NoNewCommit {
                head_anchor,
                outcomes,
                ..
            } => {
                assert_eq!(head_anchor.commit_sequence, 2);
                assert!(matches!(
                    outcomes.get(&winning_id),
                    Some(IntentOutcome::IdempotentReplay(_))
                ));
            }
            other => panic!("expected NoNewCommit IdempotentReplay, got {other:?}"),
        }

        // Step 3: Negative phantom-read protection against an already-committed object
        let phantom_obj = ObjectId::parse("object:phantom-check:pack-02").unwrap();
        let (pack_p, delta_p) = make_liveness_delta(
            "phantom-p",
            phantom_obj.clone(),
            "sensor:cam-p",
            None,
            1,
            3_000,
        );
        let domain: BTreeSet<String> = ["cam-a".to_owned(), "cam-b".to_owned()]
            .into_iter()
            .collect();
        let neg_witness = SemanticWitness::Negative(
            NegativeWitness::seal(
                genesis.clone(),
                genesis_hist,
                obj_a.clone(),
                CoverageWitness {
                    anchor: genesis.clone(),
                    authorized_domain: domain.clone(),
                    observed_domain: domain,
                    excluded_domain: BTreeSet::new(),
                    continuity: CoverageContinuity::Continuous,
                    completeness: Completeness::Complete,
                    negative_predicate: "no_conflicting_object".to_owned(),
                    stop_reason: CoverageStopReason::Complete,
                    authorized_generation: 1,
                    observed_generation: 1,
                },
                None,
            )
            .unwrap(),
        );
        let phantom_intent = CommitIntent {
            intent_id: "intent:phantom-stale".to_owned(),
            basis_anchor: genesis,
            basis_history_root: genesis_hist,
            read_witnesses: vec![neg_witness],
            writes: vec![delta_p.clone()],
            child_roots: vec![delta_p.payload_digest],
            authority: IntentAuthorityContext::active(1, 1, [Plane::Authority]),
        };
        let phantom_out = combiner
            .submit_ssi_round(
                &mut ssi,
                vec![phantom_intent],
                &[pack_p],
                ReceiptProofBudget::default(),
                false,
            )
            .unwrap();
        match phantom_out {
            CombiningRoundOutcome::NoNewCommit { outcomes, .. } => {
                assert!(matches!(
                    outcomes.get("intent:phantom-stale"),
                    Some(IntentOutcome::Aborted(w)) if w.kind == ConflictKind::NegativePhantomWrite
                ));
            }
            other => panic!("expected NoNewCommit with NegativePhantomWrite, got {other:?}"),
        }

        // Step 4: Duplicate pack objects passed to `submit_ssi_round` are deduplicated, and
        // `submit_ssi_round` refuses new work cleanly after `shutdown()`.
        let dedup_obj = ObjectId::parse("object:dedup-check:pack-03").unwrap();
        let (pack_d, delta_d) =
            make_liveness_delta("dedup-d", dedup_obj, "sensor:cam-d", None, 1, 4_000);
        let current_head = combiner
            .verified_history(ReceiptProofBudget::default())
            .unwrap()
            .unwrap();
        let dedup_intent = CommitIntent {
            intent_id: "intent:dedup-pack".to_owned(),
            basis_anchor: current_head.selection.head_anchor.clone(),
            basis_history_root: current_head.selection.head_history_root,
            read_witnesses: Vec::new(),
            writes: vec![delta_d.clone()],
            child_roots: vec![delta_d.payload_digest],
            authority: IntentAuthorityContext::active(1, 1, [Plane::Authority]),
        };
        let dedup_out = combiner
            .submit_ssi_round(
                &mut ssi,
                vec![dedup_intent],
                &[pack_d.clone(), pack_d],
                ReceiptProofBudget::default(),
                false,
            )
            .unwrap();
        assert!(matches!(dedup_out, CombiningRoundOutcome::Committed { .. }));

        let _ = combiner.shutdown().unwrap();
        let post_shutdown = combiner.submit_ssi_round(
            &mut ssi,
            Vec::new(),
            &[],
            ReceiptProofBudget::default(),
            false,
        );
        assert!(matches!(post_shutdown, Err(CombinerError::Shutdown)));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
