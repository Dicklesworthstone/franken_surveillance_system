#![forbid(unsafe_code)]
//! Authorized projection execution boundary wiring certified graph algorithm families (`FSS-154`
//! through `FSS-160`) onto O(1) `Arc`-shared [`GraphSnapshotView`] snapshots (`FSS-151`/`FSS-152`).
//!
//! Every execution enforces BEFORE expanding graph state into any algorithm:
//! 1. Cooperative cancellation (`Cancelled` with [`SnapshotGuidance::RetryWhenReady`]);
//! 2. Active capability, privacy-epoch, and authority-generation equality via
//!    [`GraphSnapshotCatalog::require_current`] before inspecting freshness;
//! 3. Exact snapshot freshness via [`GraphSnapshotCatalog::check_freshness`] (`StaleSnapshot` with
//!    [`SnapshotGuidance::ReacquireCurrentSnapshot`] whenever the anchor, authority, privacy
//!    epoch, or projection changed);
//! 4. Non-collapsed [`AbsenceBoundary`] propagation and explicit `grants_effect_authority == false`
//!    (`GRAPH-INV-004` / `GRAPH-INV-005`).

use std::error::Error;
use std::fmt;

use fss_core::{ContentDigest, ContractError, GraphAlgorithmWitness, LedgerAnchor};

use crate::assignment::{
    AssignmentProblem, KBestOutput, MatchOutput, NonAssignment, k_best_assignments_with_cancel,
    optimal_assignment_with_cancel,
};
use crate::bridges::{BridgeAnalysis, GraphBudget, analyse_bridges};
use crate::certified::{Budget, CertifiedRun};
use crate::dominators::{DominanceDirection, DominanceOutput, dominators};
use crate::dynconn::{
    DynamicConnectivityLane, DynamicConnectivityOutput, EdgeUpdate,
    dynamic_connectivity_reference_with_cancel, dynamic_connectivity_with_cancel,
};
use crate::factorized_planner::{
    ExecutedFactorizedQuery, FactorizedQueryPlanner, GraphRelationalQuery, PlannerError,
};
use crate::flow::{CutMode, FlowOutput, max_flow_min_cut_with_cancel};
use crate::gomory_hu::{GomoryHuOutput, gomory_hu_tree};
use crate::graph::GraphError;
use crate::interdiction::{InterdictionOutput, InterdictionQuery, interdiction};
use crate::ksp::{KspOutput, k_shortest_paths};
use crate::min_cost_flow::{MinCostFlowOutput, min_cost_flow_with_cancel};
use crate::paths::{
    MultiSourceOutput, ShortestPathOutput, multi_source_distances, shortest_paths_with_cancel,
};
use crate::projection::{
    AbsenceBoundary, GraphUniverse, ProjectionAuthorityScope, ProjectionGeneration,
};
use crate::scc::{SccOutput, strongly_connected_components};
use crate::set_cover::{CoverAnalysis, CoverBudget, CoverError, CoverMethod};
use crate::snapshot_view::{
    CommittedGraphRead, GraphSnapshotCatalog, GraphSnapshotView, SnapshotGuidance,
    SnapshotInvalidationReason, SnapshotViewError, TemporalRead,
};
use crate::steiner::{SteinerTreeOutput, steiner_tree_approximation};
use crate::submodular::SubmodularAnalysis;
use crate::temporal::{TemporalOutput, temporal_reachability_with_cancel};
use crate::topo::{TopoOutput, topological_schedule};

pub mod absence;

/// Typed failure returned by authorized snapshot graph-algorithm execution.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuthorizedRunError {
    /// Cooperative cancellation observed before or during execution.
    Cancelled,
    /// Snapshot view or authority validation failed.
    Snapshot(SnapshotViewError),
    /// Supplied snapshot view is stale/invalidated relative to the active catalog.
    StaleSnapshot(SnapshotInvalidationReason),
    /// Underlying certified graph algorithm failed closed (budget, precondition, overflow, cancel).
    Algorithm(GraphError),
    /// Underlying set-cover or submodular active-perception algorithm failed closed.
    Cover(CoverError),
    /// The authorized graph-relational search could not complete.
    Planner(PlannerError),
}

impl AuthorizedRunError {
    /// Stable machine error identity.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Cancelled | Self::Algorithm(GraphError::Cancelled) => {
                "ERR-GRAPH-AUTHORIZED-CANCELLED-001"
            }
            Self::Snapshot(err) => err.code(),
            Self::Planner(err) => err.code(),
            Self::StaleSnapshot(_) => "ERR-GRAPH-AUTHORIZED-STALE-SNAPSHOT-001",
            Self::Algorithm(_) => "ERR-GRAPH-AUTHORIZED-ALGORITHM-001",
            Self::Cover(_) => "ERR-GRAPH-AUTHORIZED-COVER-001",
        }
    }

    /// Safe operator/agent recovery guidance for this refusal.
    #[must_use]
    pub const fn guidance(&self) -> SnapshotGuidance {
        match self {
            Self::Cancelled | Self::Algorithm(GraphError::Cancelled) => {
                SnapshotGuidance::RetryWhenReady
            }
            Self::Snapshot(err) => err.guidance(),
            Self::Planner(PlannerError::Cancelled) => SnapshotGuidance::RetryWhenReady,
            Self::Planner(_) => SnapshotGuidance::RepairSnapshotInput,
            Self::StaleSnapshot(_) => SnapshotGuidance::ReacquireCurrentSnapshot,
            Self::Algorithm(_) | Self::Cover(_) => SnapshotGuidance::RepairSnapshotInput,
        }
    }
}

impl fmt::Display for AuthorizedRunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => write!(f, "authorized graph execution cancelled cooperatively"),
            Self::Snapshot(err) => write!(f, "snapshot authorization failed: {err}"),
            Self::Planner(err) => write!(f, "graph search failed: {err}"),
            Self::StaleSnapshot(reason) => write!(f, "stale snapshot view: {reason:?}"),
            Self::Algorithm(err) => write!(f, "certified algorithm failed: {err}"),
            Self::Cover(err) => write!(f, "cover/submodular algorithm failed: {err}"),
        }
    }
}

impl Error for AuthorizedRunError {}

impl From<SnapshotViewError> for AuthorizedRunError {
    fn from(value: SnapshotViewError) -> Self {
        Self::Snapshot(value)
    }
}

impl From<GraphError> for AuthorizedRunError {
    fn from(value: GraphError) -> Self {
        match value {
            GraphError::Cancelled => Self::Cancelled,
            other => Self::Algorithm(other),
        }
    }
}

impl From<CoverError> for AuthorizedRunError {
    fn from(value: CoverError) -> Self {
        match value {
            CoverError::Cancelled => Self::Cancelled,
            other => Self::Cover(other),
        }
    }
}

/// Authority-, anchor-, and absence-pinned output wrapper for every authorized snapshot execution.
#[derive(Clone, Debug, PartialEq)]
pub struct AuthorizedRunReceipt<T>(SnapshotAnswer<T>);

// Keep field reads ergonomic while preventing callers from swapping the result,
// proof, absence boundary or generation on a receipt after authorization.
impl<T> std::ops::Deref for AuthorizedRunReceipt<T> {
    type Target = SnapshotAnswer<T>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Fields of a derived graph answer. Only the runner constructs a verified receipt.
#[derive(Clone, Debug, PartialEq)]
pub struct SnapshotAnswer<T> {
    scope_fingerprint: ContentDigest,
    /// Completed work and result commitments, issued before returning the answer.
    pub witness: GraphAlgorithmWitness,
    /// Typed graph universe executed over.
    pub universe: GraphUniverse,
    /// Exact pinned ledger anchor.
    pub anchor: LedgerAnchor,
    /// Canonical history root. Equal materialized states can have different histories.
    pub history_root: ContentDigest,
    /// Monotonic publication number, even across identical graph bytes.
    pub view_generation: u64,
    /// Exact cryptographic projection generation stamp.
    pub projection_generation: ProjectionGeneration,
    /// Non-collapsed absence boundary (redacted/omitted nodes never laundered into certified absence!).
    pub absence_boundary: AbsenceBoundary,
    /// Certified algorithm output / run witness.
    pub result: T,
    /// Always `false`: derived graph intelligence NEVER grants effect authority (`GRAPH-INV-004`).
    pub grants_effect_authority: bool,
}

/// What a consumer can recover from a replay. Neither case grants effect
/// authority or changes the absence boundary.
#[derive(Debug, PartialEq)]
pub enum WitnessUse<'a, T> {
    /// No proof was supplied. The answer must stay out of the planning path.
    AdvisoryOnly,
    /// The supplied proof exactly matches this execution at the current committed read.
    Witnessed(&'a SnapshotAnswer<T>),
}

fn projection_id(view: &GraphSnapshotView) -> String {
    format!(
        "{}:{}:view-{}",
        view.universe().as_str(),
        view.generation().projection_digest,
        view.view_generation()
    )
}

trait SnapshotResult {
    fn issue(&self, view: &GraphSnapshotView) -> Result<GraphAlgorithmWitness, ContractError>;
}

impl<O: crate::certified::CertifiedOutput> SnapshotResult for CertifiedRun<O> {
    fn issue(&self, view: &GraphSnapshotView) -> Result<GraphAlgorithmWitness, ContractError> {
        self.witness(&projection_id(view), view.anchor().clone())
    }
}

impl SnapshotResult for ExecutedFactorizedQuery {
    fn issue(&self, view: &GraphSnapshotView) -> Result<GraphAlgorithmWitness, ContractError> {
        self.certified_run.issue(view)
    }
}

impl SnapshotResult for CoverAnalysis {
    fn issue(&self, view: &GraphSnapshotView) -> Result<GraphAlgorithmWitness, ContractError> {
        self.witness(&projection_id(view), view.anchor().clone())
    }
}

impl SnapshotResult for SubmodularAnalysis {
    fn issue(&self, view: &GraphSnapshotView) -> Result<GraphAlgorithmWitness, ContractError> {
        self.witness(&projection_id(view), view.anchor().clone())
    }
}

impl SnapshotResult for BridgeAnalysis {
    fn issue(&self, view: &GraphSnapshotView) -> Result<GraphAlgorithmWitness, ContractError> {
        self.witness(&projection_id(view), view.anchor().clone())
    }
}

impl<T> AuthorizedRunReceipt<T> {
    /// Compatibility accessor for consumers that need an owned proof.
    /// New callers can borrow the attached `witness` field without allocation.
    pub fn witness(&self) -> Result<GraphAlgorithmWitness, ContractError> {
        Ok(self.0.witness.clone())
    }

    /// Compare an external proof to the complete authorized execution. Recheck
    /// scope before looking at the supplied proof. Bare topology views lack
    /// committed record provenance and cannot qualify for planning here.
    pub fn verify_for_planning(
        &self,
        view: &GraphSnapshotView,
        catalog: &GraphSnapshotCatalog,
        authority: &ProjectionAuthorityScope,
        read: CommittedGraphRead<'_>,
        supplied: Option<&GraphAlgorithmWitness>,
        is_cancelled: &dyn Fn() -> bool,
    ) -> Result<WitnessUse<'_, T>, AuthorizedRunError> {
        authorize_snapshot_execution(view, catalog, authority, is_cancelled)?;
        if self.scope_fingerprint != view.scope_fingerprint() {
            return Err(
                SnapshotViewError::AuthorityMismatch("execution scope changed".into()).into(),
            );
        }
        if self.universe != view.universe()
            || &self.anchor != view.anchor()
            || self.history_root != view.history_root()
            || self.view_generation != view.view_generation()
            || self.projection_generation != view.generation()
            || &self.absence_boundary != view.absence_boundary()
        {
            return Err(AuthorizedRunError::StaleSnapshot(
                SnapshotInvalidationReason::LineageOrHistoryDiverged,
            ));
        }
        let Some(proof) = supplied else {
            return Ok(WitnessUse::AdvisoryOnly);
        };
        view.check_committed_read(read).map_err(record_error)?;
        if proof != &self.witness {
            return Err(GraphError::Inconsistent(
                "witness differs from the authorized execution".into(),
            )
            .into());
        }
        if is_cancelled() {
            return Err(AuthorizedRunError::Cancelled);
        }
        Ok(WitnessUse::Witnessed(&self.0))
    }

    fn wrap(
        view: &GraphSnapshotView,
        result: T,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, AuthorizedRunError>
    where
        T: SnapshotResult,
    {
        Self::wrap_with_boundary(view, view.absence_boundary().clone(), result, cancelled)
    }

    fn wrap_with_boundary(
        view: &GraphSnapshotView,
        absence_boundary: AbsenceBoundary,
        result: T,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, AuthorizedRunError>
    where
        T: SnapshotResult,
    {
        let witness = result
            .issue(view)
            .map_err(|_| GraphError::Inconsistent("cannot certify snapshot answer".into()))?;
        if cancelled() {
            return Err(AuthorizedRunError::Cancelled);
        }
        Ok(Self(SnapshotAnswer {
            scope_fingerprint: view.scope_fingerprint(),
            witness,
            universe: view.universe(),
            anchor: view.anchor().clone(),
            history_root: view.history_root(),
            view_generation: view.view_generation(),
            projection_generation: view.generation(),
            absence_boundary,
            result,
            grants_effect_authority: false,
        }))
    }
}

/// Conservatively combines two [`AbsenceBoundary`] states across paired snapshots so an
/// uncertified or redacted view can NEVER be laundered into [`AbsenceBoundary::CertifiedComplete`].
fn combine_absence_boundaries(a: &AbsenceBoundary, b: &AbsenceBoundary) -> AbsenceBoundary {
    match (a, b) {
        (AbsenceBoundary::ScopeLimited { .. }, _) | (_, AbsenceBoundary::ScopeLimited { .. }) => {
            AbsenceBoundary::ScopeLimited {
                coverage_uncertain: [a, b].iter().any(|boundary| {
                    matches!(
                        boundary,
                        AbsenceBoundary::ScopeLimited {
                            coverage_uncertain: true
                        } | AbsenceBoundary::UncertifiedOrRedacted { .. }
                    )
                }),
            }
        }
        (AbsenceBoundary::CertifiedComplete { .. }, AbsenceBoundary::CertifiedComplete { .. }) => {
            a.clone()
        }
        (
            AbsenceBoundary::UncertifiedOrRedacted {
                redacted_node_count: ra,
                suppressed_edge_count: sa,
                reason: reason_a,
            },
            AbsenceBoundary::UncertifiedOrRedacted {
                redacted_node_count: rb,
                suppressed_edge_count: sb,
                reason: reason_b,
            },
        ) => AbsenceBoundary::UncertifiedOrRedacted {
            redacted_node_count: ra.max(rb).to_owned(),
            suppressed_edge_count: sa.max(sb).to_owned(),
            reason: if reason_a == reason_b {
                reason_a.clone()
            } else {
                format!("{reason_a}; {reason_b}")
            },
        },
        (uncertified @ AbsenceBoundary::UncertifiedOrRedacted { .. }, _)
        | (_, uncertified @ AbsenceBoundary::UncertifiedOrRedacted { .. }) => uncertified.clone(),
    }
}

/// Verifies cooperative cancellation, active authority/privacy scope, and exact catalog freshness
/// BEFORE expanding `view` into any certified graph algorithm.
pub fn authorize_snapshot_execution(
    view: &GraphSnapshotView,
    catalog: &GraphSnapshotCatalog,
    authority: &ProjectionAuthorityScope,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<(), AuthorizedRunError> {
    if is_cancelled() {
        return Err(AuthorizedRunError::Cancelled);
    }
    // Check authority before returning catalog information. A withdrawn
    // reader must not learn what replaced or revoked its last view.
    match catalog.require_current(view, authority) {
        Ok(()) => {}
        Err(SnapshotViewError::ViewInvalidated { reason })
            if view.generation().privacy_epoch == authority.privacy_epoch
                && view.generation().authority_generation == authority.authority_generation =>
        {
            return Err(AuthorizedRunError::StaleSnapshot(reason));
        }
        Err(error) => return Err(error.into()),
    }
    if is_cancelled() {
        return Err(AuthorizedRunError::Cancelled);
    }
    Ok(())
}

/// Graph-relational search over one currently authorized snapshot. Validate
/// the grant before looking at any predicates, cardinalities or neighbors.
pub fn run_factorized_query_on_snapshot(
    view: &GraphSnapshotView,
    catalog: &GraphSnapshotCatalog,
    authority: &ProjectionAuthorityScope,
    query: &GraphRelationalQuery,
    budget: Budget,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<AuthorizedRunReceipt<ExecutedFactorizedQuery>, AuthorizedRunError> {
    authorize_snapshot_execution(view, catalog, authority, is_cancelled)?;
    if !matches!(
        view.universe(),
        GraphUniverse::GEvidence | GraphUniverse::GTime | GraphUniverse::GAssoc
    ) {
        return Err(AuthorizedRunError::Algorithm(
            GraphError::PreconditionFailed(
                "factorized search requires an evidence or spatiotemporal track projection"
                    .to_owned(),
            ),
        ));
    }
    let result =
        FactorizedQueryPlanner::execute_with_cancel(view.projection(), query, budget, is_cancelled)
            .map_err(|error| match error {
                PlannerError::Cancelled => AuthorizedRunError::Cancelled,
                other => AuthorizedRunError::Planner(other),
            })?;
    if is_cancelled() {
        return Err(AuthorizedRunError::Cancelled);
    }
    AuthorizedRunReceipt::wrap(view, result, is_cancelled)
}

fn require_visible_id(
    view: &GraphSnapshotView,
    id: &str,
    authority: &ProjectionAuthorityScope,
) -> Result<(), AuthorizedRunError> {
    // A denied plane will not necessarily have a per-node redaction entry.
    // On a restricted view, side inputs must come from the visible domain.
    if authority.redacted_node_ids.contains(id)
        || (matches!(
            view.absence_boundary(),
            AbsenceBoundary::ScopeLimited { .. }
        ) && view.projection().handle_for_node_id(id).is_none())
    {
        return Err(AuthorizedRunError::Snapshot(
            SnapshotViewError::AuthorityMismatch(
                "entity outside the authorized graph scope".to_owned(),
            ),
        ));
    }
    Ok(())
}

/// `FSS-154` — Runs `ALG-DYNCONN-001` (either deterministic per-state BFS reference lane or
/// optimized segment-tree rollback lane) over an authorized snapshot view.
#[allow(clippy::too_many_arguments)]
pub fn run_dynamic_connectivity_on_snapshot(
    view: &GraphSnapshotView,
    catalog: &GraphSnapshotCatalog,
    authority: &ProjectionAuthorityScope,
    unit: &str,
    relation_filter: Option<&str>,
    lane: DynamicConnectivityLane,
    batches: &[Vec<EdgeUpdate>],
    queries: &[(u32, &str, &str)],
    budget: Budget,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<AuthorizedRunReceipt<CertifiedRun<DynamicConnectivityOutput>>, AuthorizedRunError> {
    authorize_snapshot_execution(view, catalog, authority, is_cancelled)?;
    for batch in batches {
        for update in batch {
            match update {
                EdgeUpdate::Insert(a, b) | EdgeUpdate::Delete(a, b) => {
                    require_visible_id(view, a, authority)?;
                    require_visible_id(view, b, authority)?;
                }
            }
        }
    }
    for &(_, a, b) in queries {
        require_visible_id(view, a, authority)?;
        require_visible_id(view, b, authority)?;
    }
    let graph = view.projection().to_weighted_graph(unit, relation_filter)?;
    let run = match lane {
        DynamicConnectivityLane::ReferencePerStateBfs => {
            dynamic_connectivity_reference_with_cancel(
                &graph,
                batches,
                queries,
                budget,
                is_cancelled,
            )?
        }
        DynamicConnectivityLane::OptimizedSegmentTreeRollback => {
            dynamic_connectivity_with_cancel(&graph, batches, queries, budget, is_cancelled)?
        }
    };
    AuthorizedRunReceipt::wrap(view, run, is_cancelled)
}

/// `FSS-155` — Runs `ALG-BRIDGE-001` (articulation points & bridges) over an authorized snapshot view.
pub fn run_bridges_on_snapshot(
    view: &GraphSnapshotView,
    catalog: &GraphSnapshotCatalog,
    authority: &ProjectionAuthorityScope,
    root: Option<&str>,
    budget: GraphBudget,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<AuthorizedRunReceipt<BridgeAnalysis>, AuthorizedRunError> {
    authorize_snapshot_execution(view, catalog, authority, is_cancelled)?;
    if let Some(root_id) = root {
        require_visible_id(view, root_id, authority)?;
    }
    let simple = view.projection().to_undirected_simple_graph()?;
    let analysis = analyse_bridges(&simple, root, budget)?;
    if is_cancelled() {
        return Err(AuthorizedRunError::Cancelled);
    }
    AuthorizedRunReceipt::wrap(view, analysis, is_cancelled)
}

/// `FSS-155` — Runs `ALG-DOM-001` (dominators / postdominators) over an authorized snapshot view.
#[allow(clippy::too_many_arguments)]
pub fn run_dominators_on_snapshot(
    view: &GraphSnapshotView,
    catalog: &GraphSnapshotCatalog,
    authority: &ProjectionAuthorityScope,
    unit: &str,
    relation_filter: Option<&str>,
    root: &str,
    direction: DominanceDirection,
    budget: Budget,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<AuthorizedRunReceipt<CertifiedRun<DominanceOutput>>, AuthorizedRunError> {
    authorize_snapshot_execution(view, catalog, authority, is_cancelled)?;
    require_visible_id(view, root, authority)?;
    let graph = view.projection().to_weighted_graph(unit, relation_filter)?;
    let run = dominators(&graph, root, direction, budget)?;
    if is_cancelled() {
        return Err(AuthorizedRunError::Cancelled);
    }
    AuthorizedRunReceipt::wrap(view, run, is_cancelled)
}

/// `FSS-156` — Runs `ALG-SP-001` (lexicographic shortest paths) over an authorized snapshot view.
#[allow(clippy::too_many_arguments)]
pub fn run_shortest_paths_on_snapshot(
    view: &GraphSnapshotView,
    catalog: &GraphSnapshotCatalog,
    authority: &ProjectionAuthorityScope,
    unit: &str,
    relation_filter: Option<&str>,
    source: &str,
    target: Option<&str>,
    budget: Budget,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<AuthorizedRunReceipt<CertifiedRun<ShortestPathOutput>>, AuthorizedRunError> {
    authorize_snapshot_execution(view, catalog, authority, is_cancelled)?;
    require_visible_id(view, source, authority)?;
    if let Some(target_id) = target {
        require_visible_id(view, target_id, authority)?;
    }
    let graph = view.projection().to_weighted_graph(unit, relation_filter)?;
    let run = shortest_paths_with_cancel(&graph, source, target, budget, is_cancelled)?;
    if is_cancelled() {
        return Err(AuthorizedRunError::Cancelled);
    }
    AuthorizedRunReceipt::wrap(view, run, is_cancelled)
}

/// `FSS-156` — Runs `ALG-MSD-001` (multi-source Voronoi distances) over an authorized snapshot view.
#[allow(clippy::too_many_arguments)]
pub fn run_multi_source_distances_on_snapshot(
    view: &GraphSnapshotView,
    catalog: &GraphSnapshotCatalog,
    authority: &ProjectionAuthorityScope,
    unit: &str,
    relation_filter: Option<&str>,
    sources: &[&str],
    budget: Budget,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<AuthorizedRunReceipt<CertifiedRun<MultiSourceOutput>>, AuthorizedRunError> {
    authorize_snapshot_execution(view, catalog, authority, is_cancelled)?;
    for source in sources {
        require_visible_id(view, source, authority)?;
    }
    let graph = view.projection().to_weighted_graph(unit, relation_filter)?;
    let run = multi_source_distances(&graph, sources, budget)?;
    if is_cancelled() {
        return Err(AuthorizedRunError::Cancelled);
    }
    AuthorizedRunReceipt::wrap(view, run, is_cancelled)
}

/// `FSS-156` — Runs `ALG-KSP-001` (k-shortest diverse paths) over an authorized snapshot view.
#[allow(clippy::too_many_arguments)]
pub fn run_k_shortest_paths_on_snapshot(
    view: &GraphSnapshotView,
    catalog: &GraphSnapshotCatalog,
    authority: &ProjectionAuthorityScope,
    unit: &str,
    relation_filter: Option<&str>,
    source: &str,
    target: &str,
    k: u32,
    min_distinct_arcs: u32,
    max_enumerated: u32,
    budget: Budget,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<AuthorizedRunReceipt<CertifiedRun<KspOutput>>, AuthorizedRunError> {
    authorize_snapshot_execution(view, catalog, authority, is_cancelled)?;
    require_visible_id(view, source, authority)?;
    require_visible_id(view, target, authority)?;
    let graph = view.projection().to_weighted_graph(unit, relation_filter)?;
    let run = k_shortest_paths(
        &graph,
        source,
        target,
        k,
        min_distinct_arcs,
        max_enumerated,
        budget,
    )?;
    if is_cancelled() {
        return Err(AuthorizedRunError::Cancelled);
    }
    AuthorizedRunReceipt::wrap(view, run, is_cancelled)
}

/// `FSS-156` — Runs `ALG-TREACH-001` on the exact schedule installed by
/// [`GraphSnapshotCatalog::publish_temporal`]. Bare graph bytes cannot supply
/// a departure window. The current durable head and contract must still match.
#[allow(clippy::too_many_arguments)]
pub fn run_temporal_reachability_on_snapshot(
    view: &GraphSnapshotView,
    catalog: &GraphSnapshotCatalog,
    authority: &ProjectionAuthorityScope,
    read: TemporalRead<'_>,
    source: &str,
    start: (u64, u64),
    max_intervals: u32,
    budget: Budget,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<AuthorizedRunReceipt<CertifiedRun<TemporalOutput>>, AuthorizedRunError> {
    authorize_snapshot_execution(view, catalog, authority, is_cancelled)?;
    if view.universe() != GraphUniverse::GTime {
        return Err(AuthorizedRunError::Algorithm(
            GraphError::PreconditionFailed(format!(
                "temporal reachability requires G_time snapshot, got {}",
                view.universe().as_str()
            )),
        ));
    }
    require_visible_id(view, source, authority)?;
    let network = view.schedule(read).map_err(record_error)?;
    let run = temporal_reachability_with_cancel(
        network,
        source,
        start,
        max_intervals,
        budget,
        is_cancelled,
    )?;
    authorize_snapshot_execution(view, catalog, authority, is_cancelled)?;
    AuthorizedRunReceipt::wrap(view, run, is_cancelled)
}

/// `FSS-157` — Runs `ALG-MCF-001` (min-cost flow) over authorized cost and capacity snapshots.
#[allow(clippy::too_many_arguments)]
pub fn run_min_cost_flow_on_snapshots(
    costs_view: &GraphSnapshotView,
    capacities_view: &GraphSnapshotView,
    catalog: &GraphSnapshotCatalog,
    authority: &ProjectionAuthorityScope,
    cost_unit: &str,
    capacity_unit: &str,
    source: &str,
    sink: &str,
    demand: u64,
    budget: Budget,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<AuthorizedRunReceipt<CertifiedRun<MinCostFlowOutput>>, AuthorizedRunError> {
    authorize_snapshot_execution(costs_view, catalog, authority, is_cancelled)?;
    // Identical projection bytes may have been revoked and published again.
    authorize_snapshot_execution(capacities_view, catalog, authority, is_cancelled)?;
    // GRAPH-INV-001 / GRAPH-INV-002: both views must share one pinned anchor and one typed universe.
    if costs_view.anchor() != capacities_view.anchor() {
        return Err(AuthorizedRunError::Algorithm(
            GraphError::PreconditionFailed(
                "min-cost flow cost and capacity snapshots must share the same ledger anchor"
                    .to_owned(),
            ),
        ));
    }
    if costs_view.universe() != capacities_view.universe() {
        return Err(AuthorizedRunError::Algorithm(
            GraphError::PreconditionFailed(format!(
                "min-cost flow cost ({}) and capacity ({}) snapshots must share the same universe",
                costs_view.universe().as_str(),
                capacities_view.universe().as_str()
            )),
        ));
    }
    require_visible_id(costs_view, source, authority)?;
    require_visible_id(costs_view, sink, authority)?;
    let costs = costs_view.projection().to_weighted_graph(cost_unit, None)?;
    let capacities = capacities_view
        .projection()
        .to_weighted_graph(capacity_unit, None)?;
    let run = min_cost_flow_with_cancel(
        &costs,
        &capacities,
        source,
        sink,
        demand,
        budget,
        is_cancelled,
    )?;
    let combined_boundary = combine_absence_boundaries(
        costs_view.absence_boundary(),
        capacities_view.absence_boundary(),
    );
    AuthorizedRunReceipt::wrap_with_boundary(costs_view, combined_boundary, run, is_cancelled)
}

fn record_error(error: SnapshotViewError) -> AuthorizedRunError {
    match error {
        SnapshotViewError::ViewInvalidated { reason } => AuthorizedRunError::StaleSnapshot(reason),
        other => other.into(),
    }
}

fn assignment_input<'a>(
    view: &'a GraphSnapshotView,
    catalog: &GraphSnapshotCatalog,
    authority: &ProjectionAuthorityScope,
    read: CommittedGraphRead<'_>,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<(&'a AssignmentProblem, NonAssignment), AuthorizedRunError> {
    authorize_snapshot_execution(view, catalog, authority, is_cancelled)?;
    if view.universe() != GraphUniverse::GAssoc {
        return Err(AuthorizedRunError::Algorithm(
            GraphError::PreconditionFailed(format!(
                "assignment requires G_assoc snapshot, got {}",
                view.universe().as_str()
            )),
        ));
    }
    view.assignment(read).map_err(record_error)
}

/// Run `ALG-MATCH-001` on the current candidate set and pricing policy
/// installed by [`GraphSnapshotCatalog::publish_assignment`].
pub fn run_optimal_assignment_on_snapshot(
    view: &GraphSnapshotView,
    catalog: &GraphSnapshotCatalog,
    authority: &ProjectionAuthorityScope,
    read: CommittedGraphRead<'_>,
    budget: Budget,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<AuthorizedRunReceipt<CertifiedRun<MatchOutput>>, AuthorizedRunError> {
    let (problem, policy) = assignment_input(view, catalog, authority, read, is_cancelled)?;
    let run = optimal_assignment_with_cancel(problem, policy, budget, is_cancelled)?;
    authorize_snapshot_execution(view, catalog, authority, is_cancelled)?;
    AuthorizedRunReceipt::wrap(view, run, is_cancelled)
}

/// Run `ALG-MULTIMATCH-001` on the same committed domain as the single
/// optimum. The caller can choose the displayed prefix length.
pub fn run_k_best_assignments_on_snapshot(
    view: &GraphSnapshotView,
    catalog: &GraphSnapshotCatalog,
    authority: &ProjectionAuthorityScope,
    read: CommittedGraphRead<'_>,
    k: u32,
    budget: Budget,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<AuthorizedRunReceipt<CertifiedRun<KBestOutput>>, AuthorizedRunError> {
    let (problem, policy) = assignment_input(view, catalog, authority, read, is_cancelled)?;
    let run = k_best_assignments_with_cancel(problem, policy, k, budget, is_cancelled)?;
    authorize_snapshot_execution(view, catalog, authority, is_cancelled)?;
    AuthorizedRunReceipt::wrap(view, run, is_cancelled)
}

/// `FSS-158` — Runs `ALG-FLOW-001` (max-flow / min-cut) over an authorized snapshot view.
#[allow(clippy::too_many_arguments)]
pub fn run_max_flow_min_cut_on_snapshot(
    view: &GraphSnapshotView,
    catalog: &GraphSnapshotCatalog,
    authority: &ProjectionAuthorityScope,
    unit: &str,
    relation_filter: Option<&str>,
    source: &str,
    sink: &str,
    mode: CutMode,
    budget: Budget,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<AuthorizedRunReceipt<CertifiedRun<FlowOutput>>, AuthorizedRunError> {
    authorize_snapshot_execution(view, catalog, authority, is_cancelled)?;
    require_visible_id(view, source, authority)?;
    require_visible_id(view, sink, authority)?;
    let graph = view.projection().to_weighted_graph(unit, relation_filter)?;
    let run = max_flow_min_cut_with_cancel(&graph, source, sink, mode, budget, is_cancelled)?;
    AuthorizedRunReceipt::wrap(view, run, is_cancelled)
}

/// `FSS-158` — Runs `ALG-GH-001` (Gomory-Hu all-pairs min-cut tree) over an authorized snapshot view.
pub fn run_gomory_hu_on_snapshot(
    view: &GraphSnapshotView,
    catalog: &GraphSnapshotCatalog,
    authority: &ProjectionAuthorityScope,
    unit: &str,
    relation_filter: Option<&str>,
    budget: Budget,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<AuthorizedRunReceipt<CertifiedRun<GomoryHuOutput>>, AuthorizedRunError> {
    authorize_snapshot_execution(view, catalog, authority, is_cancelled)?;
    let graph = view.projection().to_weighted_graph(unit, relation_filter)?;
    let run = gomory_hu_tree(&graph, budget)?;
    if is_cancelled() {
        return Err(AuthorizedRunError::Cancelled);
    }
    AuthorizedRunReceipt::wrap(view, run, is_cancelled)
}

/// `FSS-159` — Runs `ALG-SCC-001` (strongly connected components & condensation DAG) over an
/// authorized directed snapshot view.
pub fn run_scc_on_snapshot(
    view: &GraphSnapshotView,
    catalog: &GraphSnapshotCatalog,
    authority: &ProjectionAuthorityScope,
    unit: &str,
    relation_filter: Option<&str>,
    budget: Budget,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<AuthorizedRunReceipt<CertifiedRun<SccOutput>>, AuthorizedRunError> {
    authorize_snapshot_execution(view, catalog, authority, is_cancelled)?;
    let graph = view.projection().to_weighted_graph(unit, relation_filter)?;
    let run = strongly_connected_components(&graph, budget)?;
    if is_cancelled() {
        return Err(AuthorizedRunError::Cancelled);
    }
    AuthorizedRunReceipt::wrap(view, run, is_cancelled)
}

/// `FSS-159` — Runs `ALG-TOPO-001` (lexicographic topological order, parallel frontiers, and
/// critical-path schedule) over an authorized directed acyclic snapshot view.
pub fn run_topological_schedule_on_snapshot(
    view: &GraphSnapshotView,
    catalog: &GraphSnapshotCatalog,
    authority: &ProjectionAuthorityScope,
    unit: &str,
    relation_filter: Option<&str>,
    budget: Budget,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<AuthorizedRunReceipt<CertifiedRun<TopoOutput>>, AuthorizedRunError> {
    authorize_snapshot_execution(view, catalog, authority, is_cancelled)?;
    let graph = view.projection().to_weighted_graph(unit, relation_filter)?;
    let run = topological_schedule(&graph, budget)?;
    if is_cancelled() {
        return Err(AuthorizedRunError::Cancelled);
    }
    AuthorizedRunReceipt::wrap(view, run, is_cancelled)
}

/// `FSS-160` — Runs `ALG-SETCOVER-001` gated by an authorized visibility/coverage snapshot view.
#[allow(clippy::too_many_arguments)]
pub fn run_set_cover_on_snapshot(
    view: &GraphSnapshotView,
    catalog: &GraphSnapshotCatalog,
    authority: &ProjectionAuthorityScope,
    read: CommittedGraphRead<'_>,
    method: CoverMethod,
    budget: CoverBudget,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<AuthorizedRunReceipt<CoverAnalysis>, AuthorizedRunError> {
    authorize_snapshot_execution(view, catalog, authority, is_cancelled)?;
    let problem = view.coverage(read, false).map_err(record_error)?.support();
    let analysis = problem.solve_cancellable(method, budget, &|| is_cancelled())?;
    authorize_snapshot_execution(view, catalog, authority, is_cancelled)?;
    AuthorizedRunReceipt::wrap(view, analysis, is_cancelled)
}

/// `FSS-160` — Runs `ALG-SUBMOD-001` gated by an authorized visibility/coverage snapshot view.
pub fn run_submodular_on_snapshot(
    view: &GraphSnapshotView,
    catalog: &GraphSnapshotCatalog,
    authority: &ProjectionAuthorityScope,
    read: CommittedGraphRead<'_>,
    budget: CoverBudget,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<AuthorizedRunReceipt<SubmodularAnalysis>, AuthorizedRunError> {
    authorize_snapshot_execution(view, catalog, authority, is_cancelled)?;
    let problem = view
        .coverage(read, true)
        .map_err(record_error)?
        .weighted()
        .ok_or_else(|| {
            GraphError::PreconditionFailed("a weighted coverage objective is required".into())
        })?;
    let analysis = problem.solve_cancellable(budget, &|| is_cancelled())?;
    authorize_snapshot_execution(view, catalog, authority, is_cancelled)?;
    AuthorizedRunReceipt::wrap(view, analysis, is_cancelled)
}

/// `FSS-160` — Runs `ALG-STEINER-001` (Steiner tree approximation) over an authorized snapshot view.
#[allow(clippy::too_many_arguments)]
pub fn run_steiner_on_snapshot(
    view: &GraphSnapshotView,
    catalog: &GraphSnapshotCatalog,
    authority: &ProjectionAuthorityScope,
    unit: &str,
    relation_filter: Option<&str>,
    terminals: &[&str],
    budget: Budget,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<AuthorizedRunReceipt<CertifiedRun<SteinerTreeOutput>>, AuthorizedRunError> {
    authorize_snapshot_execution(view, catalog, authority, is_cancelled)?;
    for terminal in terminals {
        require_visible_id(view, terminal, authority)?;
    }
    let graph = view.projection().to_weighted_graph(unit, relation_filter)?;
    let run = steiner_tree_approximation(&graph, terminals, budget)?;
    if is_cancelled() {
        return Err(AuthorizedRunError::Cancelled);
    }
    AuthorizedRunReceipt::wrap(view, run, is_cancelled)
}

/// `FSS-160` — Runs `ALG-INTERDICT-001` (network interdiction / robust placement) over an
/// authorized snapshot view.
#[allow(clippy::too_many_arguments)]
pub fn run_interdiction_on_snapshot(
    view: &GraphSnapshotView,
    catalog: &GraphSnapshotCatalog,
    authority: &ProjectionAuthorityScope,
    unit: &str,
    relation_filter: Option<&str>,
    query: &InterdictionQuery,
    budget: Budget,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<AuthorizedRunReceipt<CertifiedRun<InterdictionOutput>>, AuthorizedRunError> {
    authorize_snapshot_execution(view, catalog, authority, is_cancelled)?;
    for id in query
        .entries
        .iter()
        .chain(query.targets.iter())
        .chain(query.observers.keys())
        .chain(query.costs.keys())
    {
        require_visible_id(view, id, authority)?;
    }
    for sensors in query.observers.values() {
        for sensor in sensors {
            require_visible_id(view, sensor, authority)?;
        }
    }
    let graph = view.projection().to_weighted_graph(unit, relation_filter)?;
    let run = interdiction(&graph, query, budget)?;
    if is_cancelled() {
        return Err(AuthorizedRunError::Cancelled);
    }
    AuthorizedRunReceipt::wrap(view, run, is_cancelled)
}
