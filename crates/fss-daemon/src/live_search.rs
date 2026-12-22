#![forbid(unsafe_code)]
//! Live daemon DBSP $\mathcal{Z}$-set search & operational memory maintenance (`RC-92`, `RC-T85`).
//!
//! Semantic plane: `"cognition"` (strictly derived from committed daemon authority batches;
//! never mutates canonical authority ledger or grants effect authority).

use fss_core::ContentDigest;
use fss_search::dbsp_provenance::{
    DbspDifferentialWitness, DbspSearchIndex, DeletionClosureWitness, Monomial, ProvenanceError,
    SearchDeltaBatch, SearchDeltaOp, SearchHighWaterStatus, SearchProvenanceCard,
};

/// Anchor-pinned live search maintenance coordinator hosted inside `fss-daemon`.
#[derive(Clone, Debug)]
pub struct DaemonLiveSearchEngine {
    index: DbspSearchIndex,
    canonical_batches: Vec<SearchDeltaBatch>,
    paused_for_lag_test: bool,
}

impl DaemonLiveSearchEngine {
    /// Creates a live search coordinator pinned to one immutable embedding `model_generation`.
    #[must_use]
    pub fn new(model_generation: impl Into<String>) -> Self {
        Self {
            index: DbspSearchIndex::new(model_generation),
            canonical_batches: Vec::new(),
            paused_for_lag_test: false,
        }
    }

    /// Pauses or resumes incremental catch-up while canonical batches continue advancing,
    /// exposing explicit `SearchHighWaterStatus::Lagging` instead of silent partial truth.
    pub fn set_indexing_paused(&mut self, paused: bool) {
        self.paused_for_lag_test = paused;
    }

    /// Ingests one committed `SearchDeltaBatch` at `authority_anchor`.
    pub fn ingest_committed_batch(&mut self, batch: SearchDeltaBatch) -> Result<(), ProvenanceError> {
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
        if self.paused_for_lag_test {
            self.canonical_batches.push(batch);
            return Ok(());
        }
        self.index.apply_batch(&batch)?;
        self.canonical_batches.push(batch);
        Ok(())
    }

    /// Catches up any buffered batches after resuming or crash recovery.
    pub fn catch_up(&mut self) -> Result<(), ProvenanceError> {
        self.paused_for_lag_test = false;
        let hw = self.index.search_high_water();
        for batch in &self.canonical_batches {
            if batch.anchor_seq > hw {
                self.index.apply_batch(batch)?;
            }
        }
        Ok(())
    }

    /// Performs deterministic cold rebuild from canonical history (recovery from crash or
    /// monomial-cap overflow degradation).
    pub fn cold_rebuild_from_canonical(&mut self) -> Result<ContentDigest, ProvenanceError> {
        let mut rebuilt = DbspSearchIndex::new(self.index.model_generation().to_owned());
        for batch in &self.canonical_batches {
            rebuilt.apply_batch(batch)?;
        }
        let digest = rebuilt.canonical_state_digest();
        self.index = rebuilt;
        Ok(digest)
    }

    /// Current authoritative ledger anchor sequence observed by the daemon.
    #[must_use]
    pub fn authority_anchor(&self) -> u64 {
        self.canonical_batches
            .last()
            .map_or(0, |b| b.anchor_seq)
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
    pub fn verify_differential_equivalence(&self) -> Result<DbspDifferentialWitness, ProvenanceError> {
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
    pub fn explain_doc(&self, doc_id: &str, pattern_key: Option<&str>) -> Option<SearchProvenanceCard> {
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
