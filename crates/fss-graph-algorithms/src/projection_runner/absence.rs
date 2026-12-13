#![forbid(unsafe_code)]
//! GRAPH-INV-005. A negative concerns one predicate in a published graph.
//! Even a complete graph cannot establish physical absence or authorize an effect.

use std::collections::{BTreeSet, VecDeque};

use fss_core::{
    CanonicalEncoder, ContentDigest, ContractBasis, CoverageWitness, GraphAlgorithmWitness,
};

use super::{
    AuthorizedRunError, authorize_snapshot_execution, require_visible_id,
    run_shortest_paths_on_snapshot,
};
use crate::certified::Budget;
use crate::factorized_join::{
    FactorJoinProblem, PatternRelation, factorized_free_join_with_cancel,
};
use crate::graph::{GraphError, MAX_NODE_ID_LEN};
use crate::projection::{
    AbsenceBoundary, GraphUniverse, ProjectionAuthorityScope, ProjectionOrientation,
};
use crate::snapshot_view::{GraphSnapshotCatalog, GraphSnapshotView};

/// Predicates over the directed edges of one registered projection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GraphQuestion<'a> {
    /// Directed structural reachability, including the zero-hop path.
    Route {
        /// Start node.
        source: &'a str,
        /// End node.
        target: &'a str,
    },
    /// Incoming visibility factor for a canonical cell node.
    Coverage(&'a str),
    /// Any incident candidate association, including ambiguous candidates.
    Association(&'a str),
    /// Incoming direct support for a hypothesis.
    Support(&'a str),
}

impl<'a> GraphQuestion<'a> {
    fn scope(self) -> (GraphUniverse, &'a str, Option<&'a str>) {
        match self {
            Self::Route { source, target } => (GraphUniverse::GPhys, source, Some(target)),
            Self::Coverage(id) => (GraphUniverse::HVis, id, None),
            Self::Association(id) => (GraphUniverse::GAssoc, id, None),
            Self::Support(id) => (GraphUniverse::GEvidence, id, None),
        }
    }

    /// Build the exact predicate for a coverage issuer before publication.
    /// Re-publication, a different contract, or a changed endpoint requires fresh coverage.
    pub fn negative_predicate(
        self,
        basis: &ContractBasis,
        view_generation: u64,
    ) -> Result<String, GraphError> {
        let (universe, first, second) = self.scope();
        if view_generation == 0
            || basis.validate().is_err()
            || [Some(first), second].into_iter().flatten().any(|id| {
                id.is_empty() || id.len() > MAX_NODE_ID_LEN || id.chars().any(char::is_control)
            })
            || matches!(self, Self::Coverage(id) if !id.starts_with("cell/") || id == "cell/")
        {
            return Err(invalid_request());
        }
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.graph.absence_predicate.v1");
        enc.text(universe.as_str());
        enc.digest(basis.basis_digest());
        enc.u64(view_generation);
        enc.text(first);
        if let Some(id) = second {
            enc.text(id);
        }
        Ok(format!("absent:{}", ContentDigest::sha256(&enc.finish())))
    }
}

/// How the requested domain will be searched.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SearchMode {
    /// Full exact search.
    Exact,
    /// A subset may omit a match.
    Sampled,
    /// An approximate index may omit a match.
    Approximate,
}

/// Borrowed, read-only request. Only the projection publisher can pin the witness digest.
#[derive(Clone, Copy)]
pub struct GraphReviewRequest<'a> {
    /// Exact registered predicate.
    pub question: GraphQuestion<'a>,
    /// Contract active for this decision.
    pub basis: &'a ContractBasis,
    /// Coverage supplied for independent verification.
    pub coverage: Option<&'a CoverageWitness>,
    /// Sampling and approximation cannot produce an exact negative.
    pub mode: SearchMode,
    /// Includes the projection and independent verification passes.
    pub budget: Budget,
}

/// Reason to withhold a negative. All variants preserve the possibility of a match.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AbsenceGap {
    /// Reacquire the snapshot and its coverage.
    StaleSnapshot,
    /// The predicate names a node outside the available domain.
    MissingEndpoint,
    /// Obtain exact coverage over the requested domain.
    Coverage,
    /// Use an exhaustive method.
    Sampled,
    /// Use an exhaustive method.
    Approximate,
    /// Retry with sufficient operation and output budgets.
    Budget,
    /// Incomplete factor enumeration.
    Capped,
}

/// A match only establishes structural possibility, regardless of coverage quality.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GraphDecision {
    /// A projected path or relation exists.
    Match,
    /// No match for this exact predicate under the pinned coverage digest.
    CertifiedAbsence(ContentDigest),
    /// No negative conclusion may be drawn.
    UncertifiedAbsence(AbsenceGap),
}

/// Immutable result. Early refusals carry no algorithm witness or negative proof.
#[derive(Clone, Debug, PartialEq)]
pub struct GraphReview {
    decision: GraphDecision,
    boundary: AbsenceBoundary,
    publication: u64,
    algorithm: Option<GraphAlgorithmWitness>,
    proof: Option<ContentDigest>,
    reserved_operations: u64,
}

impl GraphReview {
    fn unknown(view: &GraphSnapshotView, gap: AbsenceGap) -> Self {
        Self {
            decision: GraphDecision::UncertifiedAbsence(gap),
            boundary: view.absence_boundary().clone(),
            publication: view.view_generation(),
            algorithm: None,
            proof: None,
            reserved_operations: 0,
        }
    }
    /// Typed conclusion for the requested predicate only.
    #[must_use]
    pub const fn decision(&self) -> GraphDecision {
        self.decision
    }
    /// The submitted view's declared coverage, including restrictions on positive matches.
    #[must_use]
    pub const fn absence_boundary(&self) -> &AbsenceBoundary {
        &self.boundary
    }
    /// Publication reviewed, even when the content commitment is unchanged.
    #[must_use]
    pub const fn view_generation(&self) -> u64 {
        self.publication
    }
    /// Completed registered execution, if any.
    #[must_use]
    pub const fn algorithm(&self) -> Option<&GraphAlgorithmWitness> {
        self.algorithm.as_ref()
    }
    /// Commitment for a completed search, including the independent negative check.
    #[must_use]
    pub const fn proof_digest(&self) -> Option<ContentDigest> {
        self.proof
    }
    /// Conservative projection and verification work reserved outside the inner algorithm.
    #[must_use]
    pub const fn reserved_operations(&self) -> u64 {
        self.reserved_operations
    }
    /// Derived cognition is never an effect grant.
    #[must_use]
    pub const fn grants_effect_authority(&self) -> bool {
        false
    }
}

fn invalid_request() -> GraphError {
    GraphError::PreconditionFailed("invalid graph predicate, basis or projection".to_owned())
}

fn checkpoint(cancelled: &dyn Fn() -> bool) -> Result<(), GraphError> {
    if cancelled() {
        Err(GraphError::Cancelled)
    } else {
        Ok(())
    }
}

fn coverage_digest(
    view: &GraphSnapshotView,
    predicate: &str,
    supplied: Option<&CoverageWitness>,
) -> Option<ContentDigest> {
    let AbsenceBoundary::CertifiedComplete {
        coverage_witness_digest,
    } = view.absence_boundary()
    else {
        return None;
    };
    let w = supplied?;
    if w.authorized_domain.len() != 1
        || w.observed_domain.len() != 1
        || w.anchor != *view.anchor()
        || w.anchor.privacy_epoch != view.generation().privacy_epoch
        || w.authorized_generation != view.generation().authority_generation
        || w.negative_predicate != predicate
        || !w
            .authorized_domain
            .contains(&view.projection().coverage_domain().ok()?)
        || !w.certifies_absence()
        || w.witness_digest() != *coverage_witness_digest
    {
        return None;
    }
    Some(*coverage_witness_digest)
}

// Read the canonical edge table for the registered join. The verifier below reads
// the independently indexed adjacency lists without consulting the join input.
fn relation_problem(
    view: &GraphSnapshotView,
    question: GraphQuestion<'_>,
    cancelled: &dyn Fn() -> bool,
) -> Result<FactorJoinProblem, AuthorizedRunError> {
    let mut domain = Vec::with_capacity(view.projection().node_count());
    for handle in view.projection().node_handles() {
        checkpoint(cancelled)?;
        domain.push(view.node(handle)?.node_id.clone());
    }
    let mut pairs = BTreeSet::new();
    for handle in view.projection().edge_handles() {
        checkpoint(cancelled)?;
        let edge = view.edge(handle)?;
        let source = &domain[edge.source_index as usize];
        let target = &domain[edge.target_index as usize];
        let matches = match (question, edge.relation.as_str()) {
            (GraphQuestion::Coverage(cell), "covers_cell")
                if source.starts_with("factor/") && target.starts_with("cell/") =>
            {
                target == cell
            }
            (GraphQuestion::Coverage(_), "observes_factor" | "shares_failure_domain") => false,
            (GraphQuestion::Association(id), label)
                if label.starts_with("assoc:") && label.len() > 6 =>
            {
                source == id || target == id
            }
            (GraphQuestion::Support(id), "supports") => target == id,
            (
                GraphQuestion::Support(_),
                "derived-from" | "contradicts" | "invalidates" | "supersedes" | "observed-after"
                | "required-by" | "explains",
            ) => false,
            _ => return Err(invalid_request().into()),
        };
        if matches {
            pairs.insert((source.clone(), target.clone()));
        }
    }
    Ok(FactorJoinProblem {
        variables: vec!["source".into(), "target".into()],
        domain,
        relations: vec![PatternRelation {
            name: view.universe().as_str().to_owned(),
            left_var: 0,
            right_var: 1,
            pairs: pairs.into_iter().collect(),
        }],
    })
}

fn reference_match(
    view: &GraphSnapshotView,
    question: GraphQuestion<'_>,
    cancelled: &dyn Fn() -> bool,
) -> Result<bool, AuthorizedRunError> {
    let (_, first, second) = question.scope();
    let root = view.handle_for_node_id(first).ok_or_else(invalid_request)?;
    if let Some(target) = second {
        // Unweighted reachability is independent of the path solver's arithmetic and tie breaks.
        let goal = view
            .handle_for_node_id(target)
            .ok_or_else(invalid_request)?;
        let mut seen = BTreeSet::from([root.index()]);
        let mut queue = VecDeque::from([root]);
        while let Some(node) = queue.pop_front() {
            checkpoint(cancelled)?;
            if node == goal {
                return Ok(true);
            }
            for (next, _) in view.neighbors(node)? {
                checkpoint(cancelled)?;
                if seen.insert(next.index()) {
                    queue.push_back(next);
                }
            }
        }
    } else {
        for node in view.projection().node_handles() {
            checkpoint(cancelled)?;
            for (next, handle) in view.neighbors(node)? {
                checkpoint(cancelled)?;
                let label = view.edge(handle)?.relation.as_str();
                if match question {
                    GraphQuestion::Association(_) => node == root || next == root,
                    GraphQuestion::Coverage(_) => next == root && label == "covers_cell",
                    GraphQuestion::Support(_) => next == root && label == "supports",
                    GraphQuestion::Route { .. } => return Err(invalid_request().into()),
                } {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

/// Execute against a current authorized snapshot. Withhold negatives on pressure,
/// staleness or incomplete evidence. Cancellation, revocation, malformed input,
/// overflow or oracle disagreement aborts the entire review without a proof.
pub fn review_on_snapshot(
    view: &GraphSnapshotView,
    catalog: &GraphSnapshotCatalog,
    authority: &ProjectionAuthorityScope,
    request: GraphReviewRequest<'_>,
    cancelled: &dyn Fn() -> bool,
) -> Result<GraphReview, AuthorizedRunError> {
    match authorize_snapshot_execution(view, catalog, authority, cancelled) {
        Err(AuthorizedRunError::StaleSnapshot(_)) => {
            return Ok(GraphReview::unknown(view, AbsenceGap::StaleSnapshot));
        }
        other => other?,
    }
    let (universe, first, second) = request.question.scope();
    if universe != view.universe()
        || view.projection().orientation() != ProjectionOrientation::Directed
    {
        return Err(invalid_request().into());
    }
    let predicate = request
        .question
        .negative_predicate(request.basis, view.view_generation())?;
    for id in [Some(first), second].into_iter().flatten() {
        require_visible_id(view, id, authority)?;
        if view.handle_for_node_id(id).is_none() {
            return Ok(GraphReview::unknown(view, AbsenceGap::MissingEndpoint));
        }
    }
    match request.mode {
        SearchMode::Sampled => return Ok(GraphReview::unknown(view, AbsenceGap::Sampled)),
        SearchMode::Approximate => return Ok(GraphReview::unknown(view, AbsenceGap::Approximate)),
        SearchMode::Exact => {}
    }
    // Four bounded passes over visible records for conversion, verification,
    // coverage and result construction. The registered solver meters its own work.
    let reserve = 4 * (view.projection().node_count() + view.projection().edge_count()) as u64 + 1;
    if request.budget.max_operations <= reserve || request.budget.max_output_entries == 0 {
        return Ok(GraphReview::unknown(view, AbsenceGap::Budget));
    }
    let budget = Budget::new(
        request.budget.max_operations - reserve,
        request.budget.max_output_entries,
    );
    let search = match request.question {
        GraphQuestion::Route { source, target } => run_shortest_paths_on_snapshot(
            view,
            catalog,
            authority,
            "cost",
            None,
            source,
            Some(target),
            budget,
            cancelled,
        )
        .map(|run| {
            (
                run.result.output.distance(target).is_some(),
                false,
                run.result.witness(universe.as_str(), view.anchor().clone()),
            )
        }),
        question => {
            let problem = relation_problem(view, question, cancelled)?;
            factorized_free_join_with_cancel(&problem, budget, cancelled)
                .map(|run| {
                    (
                        run.output.complete_bindings > 0,
                        run.output.capped,
                        run.witness(universe.as_str(), view.anchor().clone()),
                    )
                })
                .map_err(AuthorizedRunError::from)
        }
    };
    let (found, capped, witness) = match search {
        Err(AuthorizedRunError::Algorithm(GraphError::BudgetExhausted { .. })) => {
            checkpoint(cancelled)?;
            return Ok(GraphReview {
                reserved_operations: reserve,
                ..GraphReview::unknown(view, AbsenceGap::Budget)
            });
        }
        other => other?,
    };
    let algorithm =
        witness.map_err(|_| GraphError::Inconsistent("invalid algorithm witness".into()))?;
    let decision = if found {
        GraphDecision::Match
    } else if capped {
        GraphDecision::UncertifiedAbsence(AbsenceGap::Capped)
    } else if let Some(digest) = coverage_digest(view, &predicate, request.coverage) {
        if reference_match(view, request.question, cancelled)? {
            return Err(
                GraphError::Inconsistent("negative disagrees with adjacency".into()).into(),
            );
        }
        GraphDecision::CertifiedAbsence(digest)
    } else {
        GraphDecision::UncertifiedAbsence(AbsenceGap::Coverage)
    };
    let mut enc = CanonicalEncoder::new();
    enc.text("fss.graph.absence_review.v1");
    enc.digest(view.generation().projection_digest);
    enc.text(&predicate);
    enc.digest(algorithm.digest());
    enc.u64(request.budget.max_operations);
    enc.u64(request.budget.max_output_entries);
    enc.u64(reserve);
    match decision {
        GraphDecision::Match => enc.u8(1),
        GraphDecision::CertifiedAbsence(digest) => {
            enc.u8(2);
            enc.digest(digest);
        }
        GraphDecision::UncertifiedAbsence(AbsenceGap::Capped) => enc.u8(3),
        GraphDecision::UncertifiedAbsence(_) => enc.u8(4),
    }
    let proof = ContentDigest::sha256(&enc.finish());
    authorize_snapshot_execution(view, catalog, authority, cancelled)?;
    Ok(GraphReview {
        decision,
        boundary: view.absence_boundary().clone(),
        publication: view.view_generation(),
        algorithm: Some(algorithm),
        proof: Some(proof),
        reserved_operations: reserve,
    })
}
