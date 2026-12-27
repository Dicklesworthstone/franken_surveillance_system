#![forbid(unsafe_code)]
//! Live daemon DBSP $\mathcal{Z}$-set search & operational memory maintenance (`RC-92`, `RC-T85`).
//!
//! Semantic plane: `"cognition"` (strictly derived from committed daemon authority batches;
//! never mutates canonical authority ledger or grants effect authority).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use fss_core::{ContentDigest, DigestAlgorithm, EventHypothesis, LedgerAnchor};
use fss_search::dbsp_provenance::{
    DbspDifferentialWitness, DbspSearchIndex, DeletionClosureWitness,
    LIVE_SEARCH_DEFAULT_MODEL_GEN, LIVE_SEARCH_DELTAS_FILE, Monomial, ProvenanceBudget,
    ProvenanceError, SearchDeltaBatch, SearchDeltaOp, SearchHighWaterStatus, SearchProvenanceCard,
    append_delta_frame_synced, cleanup_owned_artifacts, event_revision_to_search_ops,
    live_search_dir, load_durable_read_only, save_checkpoint_atomic,
};

/// Anchor-pinned live search maintenance coordinator hosted inside `fss-daemon`.
///
/// Supports both in-memory test mode ([`Self::new`]) and durable root-last checkpointing mode
/// ([`Self::open_durable`]) bound to `<deployment_root>/state/live_search/`.
#[derive(Clone, Debug)]
pub struct DaemonLiveSearchEngine {
    index: DbspSearchIndex,
    canonical_batches: Vec<SearchDeltaBatch>,
    durable_dir: Option<PathBuf>,
    authority_anchor_seq: u64,
    authority_root: ContentDigest,
    policy_epoch: u64,
    privacy_epoch: u64,
    paused_for_lag_test: bool,
    checkpoint_publish_paused: bool,
    durable_initialized: bool,
}

impl DaemonLiveSearchEngine {
    /// Creates an in-memory live search coordinator pinned to one immutable `model_generation`.
    #[must_use]
    pub fn new(model_generation: impl Into<String>) -> Self {
        Self::with_budget(model_generation, ProvenanceBudget::default())
    }

    /// Creates an in-memory live search coordinator with an explicit [`ProvenanceBudget`].
    #[must_use]
    pub fn with_budget(model_generation: impl Into<String>, budget: ProvenanceBudget) -> Self {
        Self {
            index: DbspSearchIndex::with_budget(model_generation, budget),
            canonical_batches: Vec::new(),
            durable_dir: None,
            authority_anchor_seq: 0,
            authority_root: ContentDigest::new(DigestAlgorithm::Sha256, [0u8; 32]),
            policy_epoch: 1,
            privacy_epoch: 1,
            paused_for_lag_test: false,
            checkpoint_publish_paused: false,
            durable_initialized: false,
        }
    }

    /// Opens a durable live search coordinator rooted at `<deployment_root>/state/live_search/`
    /// under exclusive daemon writer ownership (`RC-92`).
    ///
    /// Lazily avoids creating `state/live_search/` on disk until the first event/retraction or
    /// explicit checkpoint write, while immediately cleaning any orphaned `.tmp` or torn delta
    /// tail if the directory already exists.
    pub fn open_durable(
        deployment_root: &Path,
        model_generation: impl Into<String>,
        budget: ProvenanceBudget,
    ) -> Result<(Self, bool), ProvenanceError> {
        let model_gen = model_generation.into();
        let search_dir = live_search_dir(deployment_root);
        let mut needs_cold_rebuild = false;
        let mut durable_initialized = false;

        let index = if search_dir.exists() {
            durable_initialized = true;
            let _ = cleanup_owned_artifacts(&search_dir)?;
            let report = load_durable_read_only(&search_dir, &model_gen);
            if report.checkpoint_corrupt.is_some() {
                needs_cold_rebuild = true;
                DbspSearchIndex::with_budget(model_gen, budget)
            } else if let Some(loaded) = report.index {
                if loaded.model_generation() != model_gen || loaded.is_degraded() {
                    needs_cold_rebuild = true;
                    DbspSearchIndex::with_budget(model_gen, budget)
                } else {
                    loaded
                }
            } else {
                DbspSearchIndex::with_budget(model_gen, budget)
            }
        } else {
            DbspSearchIndex::with_budget(model_gen, budget)
        };

        let authority_anchor_seq = index.search_high_water();
        let authority_root = index.authority_root();
        let policy_epoch = index.policy_epoch();
        let privacy_epoch = index.privacy_epoch();

        Ok((
            Self {
                index,
                canonical_batches: Vec::new(),
                durable_dir: Some(search_dir),
                authority_anchor_seq,
                authority_root,
                policy_epoch,
                privacy_epoch,
                paused_for_lag_test: false,
                checkpoint_publish_paused: false,
                durable_initialized,
            },
            needs_cold_rebuild,
        ))
    }

    /// Default immutable model generation used by live `StorageEngine` persistence.
    #[must_use]
    pub const fn default_model_generation() -> &'static str {
        LIVE_SEARCH_DEFAULT_MODEL_GEN
    }

    /// Pauses or resumes incremental catch-up while canonical batches continue advancing,
    /// exposing explicit `SearchHighWaterStatus::Lagging` instead of silent partial truth.
    pub fn set_indexing_paused(&mut self, paused: bool) {
        self.paused_for_lag_test = paused;
    }

    /// Pauses or resumes atomic `search-checkpoint.fssd` publication while still syncing
    /// `search-deltas.fsdl` frames ahead of checkpoint publication (for pre-checkpoint crash tests).
    pub fn set_checkpoint_publish_paused(&mut self, paused: bool) {
        self.checkpoint_publish_paused = paused;
    }

    /// Returns a read-only reference to the underlying [`DbspSearchIndex`].
    #[must_use]
    pub const fn index(&self) -> &DbspSearchIndex {
        &self.index
    }

    /// Returns the configured durable directory (`<root>/state/live_search`), if durable.
    #[must_use]
    pub fn durable_dir(&self) -> Option<&Path> {
        self.durable_dir.as_deref()
    }

    /// Ingests one committed `SearchDeltaBatch` at `authority_anchor`.
    pub fn ingest_committed_batch(
        &mut self,
        batch: SearchDeltaBatch,
    ) -> Result<(), ProvenanceError> {
        self.ingest_committed_batch_bound(
            batch,
            self.authority_root,
            self.policy_epoch,
            self.privacy_epoch,
            false,
        )
    }

    /// Ingests one committed `SearchDeltaBatch` bound to exact `(authority_root, policy_epoch,
    /// privacy_epoch)`, persisting its signed `FSDL` delta frame and atomic `FSSD` checkpoint when
    /// durable (`RC-92`).
    pub fn ingest_committed_batch_bound(
        &mut self,
        batch: SearchDeltaBatch,
        authority_root: ContentDigest,
        policy_epoch: u64,
        privacy_epoch: u64,
        require_contiguous: bool,
    ) -> Result<(), ProvenanceError> {
        for op in &batch.ops {
            if let SearchDeltaOp::UpsertDocument {
                model_generation, ..
            } = op
                && model_generation != self.index.model_generation()
            {
                return Err(ProvenanceError::ModelGenerationMismatch {
                    expected: self.index.model_generation().to_owned(),
                    observed: model_generation.clone(),
                });
            }
        }
        self.authority_anchor_seq = self.authority_anchor_seq.max(batch.anchor_seq);
        self.authority_root = authority_root;
        self.policy_epoch = policy_epoch;
        self.privacy_epoch = privacy_epoch;

        if self.paused_for_lag_test {
            self.canonical_batches.push(batch);
            return Ok(());
        }

        let next_frame_seq = self.index.applied_frame_seq().saturating_add(1);
        if let Some(dir) = &self.durable_dir {
            append_delta_frame_synced(
                dir,
                next_frame_seq,
                &batch,
                authority_root,
                policy_epoch,
                privacy_epoch,
            )?;
            self.durable_initialized = true;
        }

        let apply_res = self.index.apply_batch_strict(
            &batch,
            authority_root,
            policy_epoch,
            privacy_epoch,
            require_contiguous,
        );
        if let Err(err) = apply_res {
            // Persist degraded checkpoint state immediately so cold readers observe overflow/degradation!
            if self.index.is_degraded()
                && !self.checkpoint_publish_paused
                && let Some(dir) = &self.durable_dir
            {
                let _ = save_checkpoint_atomic(dir, &self.index);
            }
            return Err(err);
        }
        self.index.set_applied_frame_seq(next_frame_seq);

        self.canonical_batches.push(batch);
        if !self.checkpoint_publish_paused
            && let Some(dir) = &self.durable_dir
        {
            save_checkpoint_atomic(dir, &self.index)?;
        }
        Ok(())
    }

    /// Projects one committed daemon [`EventHypothesis`] revision directly into the live DBSP
    /// search index and persists its signed delta + root-last checkpoint (`RC-92`).
    pub fn ingest_committed_event(
        &mut self,
        commit_sequence: u64,
        authority_root: ContentDigest,
        policy_epoch: u64,
        privacy_epoch: u64,
        event: &EventHypothesis,
    ) -> Result<(), ProvenanceError> {
        let ops = event_revision_to_search_ops(event, self.index.model_generation());
        let batch = SearchDeltaBatch {
            anchor_seq: commit_sequence,
            ops,
        };
        self.ingest_committed_batch_bound(batch, authority_root, policy_epoch, privacy_epoch, false)
    }

    /// Emits an exact algebraic negative-weight retraction (`x_k -> 0`) on source deletion,
    /// tombstone publication, or privacy-mask tightening and atomically publishes the checkpoint.
    pub fn retract_source_and_checkpoint(
        &mut self,
        commit_sequence: u64,
        authority_root: ContentDigest,
        policy_epoch: u64,
        privacy_epoch: u64,
        source_var: impl Into<String>,
        reason: impl Into<String>,
    ) -> Result<(), ProvenanceError> {
        let batch = SearchDeltaBatch {
            anchor_seq: commit_sequence,
            ops: vec![SearchDeltaOp::RetractSource {
                source_var: source_var.into(),
                reason: reason.into(),
            }],
        };
        self.ingest_committed_batch_bound(batch, authority_root, policy_epoch, privacy_epoch, false)
    }

    /// Records a bounded advisory trauma-guard penalty (`<= 5_000 bps`, never canonical truth)
    /// and atomically publishes the checkpoint.
    ///
    /// Pass the committed batch's `&batch.new_anchor` in place of the separate sequence,
    /// authority root, policy epoch and privacy epoch arguments. The authority root is the
    /// anchor's `state_root`. The index caps higher penalties at 5,000 basis points.
    pub fn record_trauma_penalty_and_checkpoint(
        &mut self,
        anchor: &LedgerAnchor,
        pattern_key: impl Into<String>,
        penalty_bps: u16,
        provenance: Monomial,
    ) -> Result<(), ProvenanceError> {
        let batch = SearchDeltaBatch {
            anchor_seq: anchor.commit_sequence,
            ops: vec![SearchDeltaOp::RecordTraumaPenalty {
                pattern_key: pattern_key.into(),
                penalty_bps,
                provenance,
            }],
        };
        self.ingest_committed_batch_bound(
            batch,
            anchor.state_root,
            anchor.policy_epoch,
            anchor.privacy_epoch,
            false,
        )
    }

    /// Explicitly publishes the current index state atomically to `search-checkpoint.fssd`.
    pub fn publish_checkpoint_now(&mut self) -> Result<ContentDigest, ProvenanceError> {
        if let Some(dir) = &self.durable_dir {
            self.durable_initialized = true;
            save_checkpoint_atomic(dir, &self.index)
        } else {
            Ok(self.index.canonical_state_digest())
        }
    }

    /// Deterministically rebuilds the live search index from canonical committed event revisions
    /// and tombstoned source digests (skipping deleted sources so tombstoned evidence never
    /// resurrects), then atomically replaces the durable checkpoint (`RC-92`).
    pub fn rebuild_from_committed_events(
        &mut self,
        committed_events: &[(u64, EventHypothesis)],
        tombstoned_digests: &BTreeSet<ContentDigest>,
        head_commit_sequence: u64,
        head_authority_root: ContentDigest,
        policy_epoch: u64,
        privacy_epoch: u64,
    ) -> Result<ContentDigest, ProvenanceError> {
        let mut rebuilt = DbspSearchIndex::with_budget(
            self.index.model_generation().to_owned(),
            self.index.budget(),
        );
        let mut new_batches = Vec::new();
        for (seq, event) in committed_events {
            let ops = event_revision_to_search_ops(event, rebuilt.model_generation());
            let batch = SearchDeltaBatch {
                anchor_seq: *seq,
                ops,
            };
            rebuilt.apply_batch_strict(
                &batch,
                head_authority_root,
                policy_epoch,
                privacy_epoch,
                false,
            )?;
            new_batches.push(batch);
        }
        if !tombstoned_digests.is_empty() {
            let retract_ops: Vec<SearchDeltaOp> = tombstoned_digests
                .iter()
                .map(|d| SearchDeltaOp::RetractSource {
                    source_var: format!("ev:{}", d.to_text()),
                    reason: "deletion_tombstone".to_owned(),
                })
                .collect();
            let retract_batch = SearchDeltaBatch {
                anchor_seq: head_commit_sequence.max(rebuilt.search_high_water()),
                ops: retract_ops,
            };
            rebuilt.apply_batch(&retract_batch)?;
            new_batches.push(retract_batch);
        }
        rebuilt.bind_anchor_metadata(
            head_commit_sequence,
            head_authority_root,
            policy_epoch,
            privacy_epoch,
        );
        self.index = rebuilt;
        self.canonical_batches = new_batches;
        self.authority_anchor_seq = head_commit_sequence;
        self.authority_root = head_authority_root;
        self.policy_epoch = policy_epoch;
        self.privacy_epoch = privacy_epoch;

        let digest = self.index.canonical_state_digest();
        if (self.durable_initialized || !committed_events.is_empty())
            && let Some(dir) = &self.durable_dir
        {
            self.durable_initialized = true;
            // Remove stale delta log frames superseded by the rebuilt root-last checkpoint so
            // future read-only loads never replay pre-rebuild frames on top of the clean state.
            let stale_log = dir.join(LIVE_SEARCH_DELTAS_FILE);
            if stale_log.exists() {
                let _ = std::fs::remove_file(&stale_log);
            }
            save_checkpoint_atomic(dir, &self.index)?;
        }
        Ok(digest)
    }

    /// Catches up any buffered batches after resuming or crash recovery.
    pub fn catch_up(&mut self) -> Result<(), ProvenanceError> {
        self.paused_for_lag_test = false;
        let hw = self.index.search_high_water();
        for batch in &self.canonical_batches {
            if batch.anchor_seq > hw {
                let next_frame_seq = self.index.applied_frame_seq().saturating_add(1);
                if let Some(dir) = &self.durable_dir {
                    append_delta_frame_synced(
                        dir,
                        next_frame_seq,
                        batch,
                        self.authority_root,
                        self.policy_epoch,
                        self.privacy_epoch,
                    )?;
                    self.durable_initialized = true;
                }
                self.index.apply_batch_strict(
                    batch,
                    self.authority_root,
                    self.policy_epoch,
                    self.privacy_epoch,
                    false,
                )?;
                self.index.set_applied_frame_seq(next_frame_seq);
            }
        }
        if !self.checkpoint_publish_paused
            && self.durable_initialized
            && let Some(dir) = &self.durable_dir
        {
            save_checkpoint_atomic(dir, &self.index)?;
        }
        Ok(())
    }

    /// Performs deterministic cold rebuild from canonical history (recovery from crash or
    /// monomial-cap overflow degradation).
    pub fn cold_rebuild_from_canonical(&mut self) -> Result<ContentDigest, ProvenanceError> {
        let mut rebuilt = DbspSearchIndex::with_budget(
            self.index.model_generation().to_owned(),
            self.index.budget(),
        );
        for batch in &self.canonical_batches {
            rebuilt.apply_batch(batch)?;
        }
        rebuilt.bind_anchor_metadata(
            self.authority_anchor_seq,
            self.authority_root,
            self.policy_epoch,
            self.privacy_epoch,
        );
        let digest = rebuilt.canonical_state_digest();
        self.index = rebuilt;
        if !self.checkpoint_publish_paused
            && self.durable_initialized
            && let Some(dir) = &self.durable_dir
        {
            save_checkpoint_atomic(dir, &self.index)?;
        }
        Ok(digest)
    }

    /// Current authoritative ledger anchor sequence observed by the daemon.
    #[must_use]
    pub fn authority_anchor(&self) -> u64 {
        self.authority_anchor_seq
            .max(self.canonical_batches.last().map_or(0, |b| b.anchor_seq))
    }

    /// Current high-water alignment status (`Aligned`, `Lagging`, or `DegradedNeedsColdRebuild`).
    #[must_use]
    pub fn high_water_status(&self) -> SearchHighWaterStatus {
        self.index.high_water_status(self.authority_anchor())
    }

    /// Certifies the Cross-Plane Retraction Invariant before deletion closure completes.
    pub fn certify_deletion_closure(
        &self,
        retracted_source: &str,
        deletion_anchor_seq: u64,
    ) -> Result<DeletionClosureWitness, ProvenanceError> {
        self.index
            .certify_deletion_closure(retracted_source, deletion_anchor_seq)
    }

    /// Verifies differential equivalence $\mathcal{I}(\mathcal{D}(Q(S))) = Q(S)$ against cold rebuild.
    pub fn verify_differential_equivalence(
        &self,
    ) -> Result<DbspDifferentialWitness, ProvenanceError> {
        self.index
            .verify_differential_equivalence(&self.canonical_batches)
    }

    /// Runs a hybrid lexical+semantic query over live indexed documents.
    #[must_use]
    pub fn query(
        &self,
        query_tokens: &[&str],
        query_embedding_q15: &[i16],
        pattern_key: Option<&str>,
    ) -> Vec<(String, i64)> {
        self.index
            .query_hybrid(query_tokens, query_embedding_q15, pattern_key)
    }

    /// Explains one document with its $\mathbb{Z}[X]$ provenance polynomial and shared-failure domains.
    #[must_use]
    pub fn explain_doc(
        &self,
        doc_id: &str,
        pattern_key: Option<&str>,
    ) -> Option<SearchProvenanceCard> {
        self.index.explain_doc(doc_id, pattern_key)
    }

    /// Helper constructing a live perception upsert batch for `supervisor_tick.rs`.
    #[must_use]
    pub fn perception_batch(
        anchor_seq: u64,
        doc_id: impl Into<String>,
        tokens: Vec<String>,
        embedding_q15: Vec<i16>,
        model_generation: impl Into<String>,
        provenance: Monomial,
    ) -> SearchDeltaBatch {
        SearchDeltaBatch {
            anchor_seq,
            ops: vec![SearchDeltaOp::UpsertDocument {
                doc_id: doc_id.into(),
                tokens,
                embedding_q15,
                model_generation: model_generation.into(),
                provenance,
                weight: 1,
            }],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn committed_penalty_binds_the_ledger_anchor_and_preserves_the_advisory_cap()
    -> Result<(), ProvenanceError> {
        let anchor = LedgerAnchor {
            commit_sequence: 17,
            state_root: ContentDigest::sha256(b"committed search state"),
            policy_epoch: 3,
            privacy_epoch: 8,
            ..LedgerAnchor::genesis("site:search")
        };
        for (requested, applied) in [(1_250, 1_250), (5_000, 5_000), (9_999, 5_000)] {
            let mut engine = DaemonLiveSearchEngine::new("model:search");
            let mut expected = engine.index().clone();
            let provenance = Monomial::var("feedback:review-1");
            expected.apply_batch_strict(
                &SearchDeltaBatch {
                    anchor_seq: 17,
                    ops: vec![SearchDeltaOp::RecordTraumaPenalty {
                        pattern_key: "pattern:entry".to_owned(),
                        penalty_bps: applied,
                        provenance: provenance.clone(),
                    }],
                },
                anchor.state_root,
                3,
                8,
                false,
            )?;
            engine.record_trauma_penalty_and_checkpoint(
                &anchor,
                "pattern:entry",
                requested,
                provenance,
            )?;
            assert_eq!(engine.authority_anchor(), 17);
            assert_eq!(engine.index().search_high_water(), 17);
            assert_eq!(engine.index().authority_root(), anchor.state_root);
            assert_eq!(engine.index().policy_epoch(), 3);
            assert_eq!(engine.index().privacy_epoch(), 8);
            assert_eq!(
                engine.index().canonical_state_digest(),
                expected.canonical_state_digest()
            );
        }
        Ok(())
    }

    #[test]
    fn penalty_provenance_overflow_keeps_the_previous_high_water() {
        let anchor = LedgerAnchor {
            commit_sequence: 1,
            ..LedgerAnchor::genesis("site:search")
        };
        let mut engine =
            DaemonLiveSearchEngine::with_budget("model:search", ProvenanceBudget::new(1, 1));
        let provenance =
            Monomial::from_vars(["feedback:first".to_owned(), "feedback:second".to_owned()]);
        assert_eq!(
            engine.record_trauma_penalty_and_checkpoint(
                &anchor,
                "pattern:entry",
                1_250,
                provenance
            ),
            Err(ProvenanceError::DegreeOverflow {
                degree: 2,
                max_degree: 1
            })
        );
        assert_eq!(engine.index().search_high_water(), 0);
        assert_eq!(
            engine.high_water_status(),
            SearchHighWaterStatus::DegradedNeedsColdRebuild { last_valid_seq: 0 }
        );
    }
}
