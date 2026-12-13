#![forbid(unsafe_code)]
//! GRAPH-INV-007. Follow a durable evidence ledger one contiguous commit at a time.
//! This is an owner-side verifier of the complete MVCC incidence graph. A signed
//! weight is bookkeeping, never an absence certificate or command authorization.

use fss_core::{CanonicalEncoder, ContentDigest, ContractBasis, GraphAlgorithmWitness, Plane};
use fss_graph_algorithms::{
    GraphError,
    certified::Budget,
    projection::{GraphUniverse, ProjectionAuthorityScope},
    zset::{self, ZSetGraphState, ZSetMaintenanceOutput},
};
use fss_ledger::{
    DerivedCacheKind, DerivedGenerationPin, DerivedHighWaterState, DurableReferenceLedger,
    HighWaterPlan, HighWaterProtocol, ReplayPageBudget,
};

use crate::{
    HistoryChainMode, PayloadResolver, ProjectionAnchor, ProjectionError, ProjectionSnapshot,
    replay_onto_snapshot,
};

/// The caller must renew these inputs from the current owner on every operation.
#[derive(Clone, Copy)]
pub struct GraphRead<'a> {
    /// Durable owner, including its pending-append and external-mutation checks.
    pub ledger: &'a DurableReferenceLedger,
    /// Exact semantic contract of this view.
    pub basis: &'a ContractBasis,
    /// Active generation pin for this graph cache.
    pub generation: &'a DerivedGenerationPin,
    /// Active capability and privacy projection.
    pub authority: &'a ProjectionAuthorityScope,
}

/// A step always considers exactly one batch, including a commit with no graph changes.
#[derive(Clone, Copy, Debug)]
pub struct ReplayBudget {
    /// Canonical ledger bytes the cursor may read.
    pub batch_bytes: u64,
    /// Aggregate resolved bytes admitted for decoding this commit.
    pub payload_bytes: u64,
    /// Maximum non-zero typed edges admitted to the complete export.
    pub edges: usize,
    /// Incremental computation and output limits.
    pub algorithm: Budget,
}

/// A rejected step leaves the last verified prefix intact.
#[derive(Debug)]
pub enum ReplayError {
    /// Scope denied or revoked. Do not disclose hidden endpoints.
    Unauthorized,
    /// Pending append or changed journal. Reconcile with the durable owner first.
    Reconcile,
    /// Wrong generation, contract, site or history. Start again from verified genesis.
    Rebuild,
    /// The verified prefix is behind a newer commit. Continue stepping.
    Behind,
    /// The requested ledger page cannot fit its byte allowance.
    PageLimit,
    /// A payload, edge or follow-log contract failed.
    Projection(Box<ProjectionError>),
    /// Cancellation, work/output exhaustion or a graph calculation failure.
    Graph(GraphError),
    /// The incremental result disagreed with the authoritative projection.
    Diverged,
}

impl std::fmt::Display for ReplayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "graph replay failed ({self:?})")
    }
}
impl std::error::Error for ReplayError {}
impl From<ProjectionError> for ReplayError {
    fn from(err: ProjectionError) -> Self {
        Self::Projection(Box::new(err))
    }
}
impl From<GraphError> for ReplayError {
    fn from(err: GraphError) -> Self {
        Self::Graph(err)
    }
}

/// One verified transition. The graph witness covers the Z-set calculation.
/// The byte and edge counters account separately for the source and full export.
#[derive(Debug)]
pub struct GraphStep {
    /// Exact applied batch, authority root and canonical history.
    pub anchor: ProjectionAnchor,
    /// Sealed FSS-107 state after this step.
    pub watermark: DerivedHighWaterState,
    /// Nonzero if this prefix is behind the observed ledger head.
    pub remaining_batches: usize,
    /// Canonical ledger bytes in this step.
    pub batch_bytes: u64,
    /// Total resolved payload bytes admitted for decoding.
    pub payload_bytes: u64,
    /// Number of typed edges examined by the complete export.
    pub edges_checked: usize,
    /// Complete ordered changes, with no silent prefix.
    pub delta: ZSetMaintenanceOutput,
    /// Exact ALG-ZSET-001 execution bound to this publication.
    pub witness: GraphAlgorithmWitness,
}

/// Only genesis and verified transitions can produce this state. In particular,
/// a caller-supplied cursor or snapshot cannot stand in for prior graph content.
pub struct GraphReplay {
    snapshot: ProjectionSnapshot,
    graph: ZSetGraphState,
    watermark: DerivedHighWaterState,
    basis: ContentDigest,
    authority: ProjectionAuthorityScope,
}

impl GraphRead<'_> {
    fn check(self) -> Result<ContentDigest, ReplayError> {
        let scope = self.authority;
        // These MVCC tables contain edges from multiple source planes. There
        // is no safe per-edge redaction after resolving and expanding them.
        if !scope.capability_active
            || !scope.privacy_active
            || scope.authority_generation != scope.expected_authority_generation
            || scope.privacy_epoch != self.ledger.current().anchor.privacy_epoch
            || !scope.allowed_universes.contains(&GraphUniverse::GEvidence)
            || !scope.redacted_node_ids.is_empty()
            || ![Plane::Authority, Plane::Cognition, Plane::Effect]
                .iter()
                .all(|p| scope.allowed_planes.contains(p))
        {
            return Err(ReplayError::Unauthorized);
        }
        if self.generation.cache_kind != DerivedCacheKind::Graph || self.basis.validate().is_err() {
            return Err(ReplayError::Rebuild);
        }
        self.ledger
            .verify_durable_head()
            .map_err(|_| ReplayError::Reconcile)?;
        Ok(self.basis.basis_digest())
    }
}

// Keep the standard SHA-256 and payload decoding checks even for a custom
// resolver. The resolver owns fetch limits. This allowance precedes decode.
struct PagePayloads<'a> {
    resolver: &'a dyn PayloadResolver,
    remaining: std::sync::atomic::AtomicU64,
}
impl PayloadResolver for PagePayloads<'_> {
    fn resolve(&self, digest: &ContentDigest) -> Result<Option<Vec<u8>>, ProjectionError> {
        let bytes = self.resolver.resolve(digest)?;
        if let Some(data) = &bytes {
            use std::sync::atomic::Ordering::Relaxed;
            self.remaining
                .try_update(Relaxed, Relaxed, |left| left.checked_sub(data.len() as u64))
                .map_err(|_| {
                    ProjectionError::InvalidRequest("graph payload byte limit exceeded")
                })?;
        }
        Ok(bytes)
    }
}

fn checkpoint(cancelled: &dyn Fn() -> bool) -> Result<(), ReplayError> {
    if cancelled() {
        return Err(GraphError::Cancelled.into());
    }
    Ok(())
}

impl GraphReplay {
    /// Begin at the durable genesis with no inferred prior state.
    pub fn new(read: GraphRead<'_>) -> Result<Self, ReplayError> {
        let basis = read.check()?;
        let cursor = read
            .ledger
            .replay_cursor_genesis()
            .map_err(|_| ReplayError::Reconcile)?;
        let mode = HistoryChainMode::V1LedgerOracle;
        let anchor = ProjectionAnchor::genesis(cursor.last_anchor(), mode)?;
        if anchor.history_root != cursor.history_root() {
            return Err(ReplayError::Diverged);
        }
        let graph = ZSetGraphState::default();
        let watermark = DerivedHighWaterState::new(read.generation.clone(), cursor, graph.digest())
            .map_err(|_| ReplayError::Rebuild)?;
        Ok(Self {
            snapshot: ProjectionSnapshot::empty(anchor, mode),
            graph,
            watermark,
            basis,
            authority: read.authority.clone(),
        })
    }

    /// Last applied sequence, including no-op commits. This is not a freshness claim.
    #[must_use]
    pub fn sequence(&self) -> u64 {
        self.watermark.cursor().sequence()
    }

    fn validate(&self, read: GraphRead<'_>) -> Result<(), ReplayError> {
        if &self.authority != read.authority {
            return Err(ReplayError::Unauthorized);
        }
        if read.check()? != self.basis || read.generation != self.watermark.generation() {
            return Err(ReplayError::Rebuild);
        }
        Ok(())
    }

    /// Expose the graph only at a fresh, exact durable head. During catch-up
    /// the caller can inspect historical step receipts but cannot read ahead.
    pub fn current(&self, read: GraphRead<'_>) -> Result<&ZSetGraphState, ReplayError> {
        self.validate(read)?;
        if self.sequence() < read.ledger.current().anchor.commit_sequence {
            return Err(ReplayError::Behind);
        }
        if self.watermark.cursor().last_anchor() != &read.ledger.current().anchor
            || self.watermark.cursor().history_root() != read.ledger.head_history_root()
        {
            return Err(ReplayError::Rebuild);
        }
        Ok(&self.graph)
    }

    /// Verify and atomically advance one commit. Returns None only at a verified head.
    pub fn step(
        &mut self,
        read: GraphRead<'_>,
        resolver: &dyn PayloadResolver,
        limit: ReplayBudget,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Option<GraphStep>, ReplayError> {
        checkpoint(cancelled)?;
        self.validate(read)?;
        let budget =
            ReplayPageBudget::new(1, limit.batch_bytes).map_err(|_| ReplayError::PageLimit)?;
        let page = match HighWaterProtocol::evaluate_durable(
            read.ledger,
            &self.watermark,
            read.generation,
            budget,
            cancelled(),
        )
        .map_err(|e| match e {
            fss_ledger::HighWaterError::BatchExceedsByteBudget { .. } => ReplayError::PageLimit,
            _ => ReplayError::Rebuild,
        })? {
            HighWaterPlan::UpToDate { .. } => {
                checkpoint(cancelled)?;
                return Ok(None);
            }
            HighWaterPlan::IncrementalCatchUp { page, .. } => page,
            HighWaterPlan::Cancelled { .. } => return Err(GraphError::Cancelled.into()),
            HighWaterPlan::RebuildRequired { .. } => return Err(ReplayError::Rebuild),
            HighWaterPlan::BlockedPendingReconciliation { .. } => {
                return Err(ReplayError::Reconcile);
            }
        };
        let [batch] = page.batches.as_slice() else {
            return Err(ReplayError::Diverged);
        };
        if batch.basis_anchor != *self.watermark.cursor().last_anchor()
            || batch.new_anchor != *page.next_cursor.last_anchor()
        {
            return Err(ReplayError::Diverged);
        }
        checkpoint(cancelled)?;
        let payloads = PagePayloads {
            resolver,
            remaining: limit.payload_bytes.into(),
        };
        let next = replay_onto_snapshot(self.snapshot.clone(), &page.batches, &payloads)?;
        checkpoint(cancelled)?;
        if next.anchor.history_root != page.next_cursor.history_root()
            || next.anchor.high_water_digest != batch.batch_digest
        {
            return Err(ReplayError::Diverged);
        }
        let edges_checked = next.tables.counters.active_zset_edges;
        if edges_checked > limit.edges {
            return Err(GraphError::BudgetExhausted {
                dimension: "projection_edges",
                limit: limit.edges as u64,
            }
            .into());
        }
        let follow = next.follow_since(self.sequence(), 1)?;
        let [summary] = follow.commits.as_slice() else {
            return Err(ReplayError::Diverged);
        };
        if follow.has_more
            || summary.batch_id != batch.batch_id
            || summary.authority_root != next.anchor.authority_root
        {
            return Err(ReplayError::Diverged);
        }
        let (graph, run) = zset::advance_cancellable(
            &self.graph,
            &summary.to_zset_delta_batch(),
            limit.algorithm,
            cancelled,
        )?;
        if graph != next.to_zset_graph_state()? {
            return Err(ReplayError::Diverged);
        }
        let watermark = self
            .watermark
            .commit_advance(&page, graph.digest(), read.generation)
            .map_err(|_| ReplayError::Rebuild)?;
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.graph.verified_follow.v1");
        enc.digest(self.basis);
        enc.u64(self.authority.authority_generation);
        enc.digest(self.watermark.watermark_digest());
        enc.digest(watermark.watermark_digest());
        enc.digest(batch.batch_digest);
        let publication = ContentDigest::sha256(&enc.finish());
        let witness = run
            .witness(
                &format!("G_evidence:{publication}"),
                batch.new_anchor.clone(),
            )
            .map_err(|_| ReplayError::Diverged)?;
        self.validate(read)?;
        checkpoint(cancelled)?;
        let receipt = GraphStep {
            anchor: next.anchor,
            watermark: watermark.clone(),
            remaining_batches: page.remaining_batches,
            batch_bytes: page.bytes_accounted,
            payload_bytes: limit.payload_bytes - payloads.remaining.into_inner(),
            edges_checked,
            delta: run.output,
            witness,
        };
        self.snapshot = next;
        self.graph = graph;
        self.watermark = watermark;
        Ok(Some(receipt))
    }
}
