#![forbid(unsafe_code)]
//! `ALG-ZSET-001` — DBSP Abelian group `Z-set` incremental view maintenance over capsule deltas.
//!
//! Represents collections and changes uniformly as sorted maps from canonical tuple keys to
//! non-zero signed integer multiplicities (`i64`). Linear operators (`filter`, `project`,
//! degree aggregation) satisfy `Delta(L(S)) = L(Delta(S))`, and bilinear relational joins satisfy
//! `Delta(A join B) = (Delta A join B_prev) + (A_prev join Delta B) + (Delta A join Delta B)`
//! (`Q(I(Delta)) == I(Delta Q)` exactness).

use std::collections::{BTreeMap, btree_map::Entry};

use fss_core::{CanonicalEncoder, ContentDigest};

use crate::certified::{
    AlgorithmIdentity, BoundRow, Budget, CertifiedOutput, CertifiedRun, InputShape, Meter,
    OUTPUT_ENTRIES, add, mul, query_digest, query_encoder,
};
use crate::graph::GraphError;

/// Projection digest domain (`SCHEMA-DOMAIN-GRAPH-ZSET-PROJECTION-001`).
pub const PROJECTION_DOMAIN: &str = "fss.graph.zset_projection.v1";
/// Output digest domain (`SCHEMA-DOMAIN-GRAPH-ZSET-OUTPUT-001`).
pub const OUTPUT_DOMAIN: &str = "fss.graph.zset_output.v1";
/// Decision-path digest domain (`SCHEMA-DOMAIN-GRAPH-ZSET-DECISION-PATH-001`).
pub const DECISION_PATH_DOMAIN: &str = "fss.graph.zset_decision_path.v1";

/// Registered identity (`architecture/graph_algorithms.json`, `ALG-ZSET-001`).
pub static IDENTITY: AlgorithmIdentity = AlgorithmIdentity {
    algorithm_id: "ALG-ZSET-001",
    algorithm_name: "zset_incremental_maintenance",
    tie_break_rule: "commit sequence then stable tuple key",
    complexity_witness: "delta tuple updates and circuit activations",
    output_size_witness: "<= 2 * |Delta| base and degree records",
    exactness: "exact",
    implementation_id: "fss-graph-algorithms:alg-zset-001:dbsp-abelian-zset-bilinear-join-delta:v2",
    tie_break_policy_id: "tie:commit-sequence-then-lexicographic-tuple-key:v1",
    policy_id: "graph-policy:incremental-zset:signed-i64-multiplicity:canonical-consolidation:bilinear-delta-join:tie:commit-sequence-then-lexicographic-tuple-key:v1",
    complexity_bound_id: "bound:alg-zset-001:delta-tuples-plus-circuit-activations:v2",
    output_domain: OUTPUT_DOMAIN,
    decision_path_domain: DECISION_PATH_DOMAIN,
};

/// Registered complexity bound for `v` nodes, `e` edges, and `d` delta tuples.
#[must_use]
pub fn bound(v: u64, e: u64, d: u64) -> Vec<BoundRow> {
    let cap = add(v, e).max(d);
    vec![
        ("delta_tuple_updates", add(mul(5, d), mul(2, cap))),
        (
            "circuit_activations",
            add(mul(3, mul(d, add(cap, 2))), mul(5, cap)),
        ),
        (OUTPUT_ENTRIES, mul(2, d)),
    ]
}

/// Canonical Abelian group `Z-set` mapping keys `K` to non-zero `i64` multiplicities.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ZSet<K: Ord> {
    entries: BTreeMap<K, i64>,
}

impl<K: Ord + Clone> ZSet<K> {
    /// Empty `Z-set` (additive identity `0`).
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Builds a consolidated `Z-set` from `(key, weight)` pairs, summing duplicates and dropping
    /// zero weights.
    ///
    /// # Errors
    ///
    /// Returns [`GraphError::ArithmeticOverflow`] if a consolidated weight does not fit `i64`.
    pub fn from_iter_checked<I>(iter: I) -> Result<Self, GraphError>
    where
        I: IntoIterator<Item = (K, i64)>,
    {
        consolidate(iter.into_iter(), std::convert::identity, &mut || Ok(()))
    }

    /// Adds `delta` to the multiplicity of `key`, removing the entry if the new multiplicity is 0.
    ///
    /// # Errors
    ///
    /// Returns [`GraphError::ArithmeticOverflow`] on `i64` overflow.
    pub fn add_weight(&mut self, key: K, delta: i64) -> Result<(), GraphError> {
        if delta == 0 {
            return Ok(());
        }
        let next = match self.entries.get(&key) {
            Some(&cur) => cur
                .checked_add(delta)
                .ok_or(GraphError::ArithmeticOverflow("zset_multiplicity"))?,
            None => delta,
        };
        if next == 0 {
            self.entries.remove(&key);
        } else {
            self.entries.insert(key, next);
        }
        Ok(())
    }

    /// Multiplicity of `key` (`0` if absent).
    #[must_use]
    pub fn weight(&self, key: &K) -> i64 {
        self.entries.get(key).copied().unwrap_or(0)
    }

    /// Number of non-zero entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the `Z-set` is identically zero.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Iterates `(key, weight)` in ascending key order.
    pub fn iter(&self) -> impl Iterator<Item = (&K, &i64)> {
        self.entries.iter()
    }

    /// Additive inverse `-self`.
    ///
    /// # Errors
    ///
    /// Returns [`GraphError::ArithmeticOverflow`] if any weight is `i64::MIN`.
    pub fn negate(&self) -> Result<Self, GraphError> {
        let mut out = BTreeMap::new();
        for (k, &w) in &self.entries {
            let neg = w
                .checked_neg()
                .ok_or(GraphError::ArithmeticOverflow("zset_negate"))?;
            out.insert(k.clone(), neg);
        }
        Ok(Self { entries: out })
    }

    /// Abelian group sum `self + other` (`I(Delta)` integration step).
    ///
    /// # Errors
    ///
    /// Returns [`GraphError::ArithmeticOverflow`] on `i64` overflow.
    pub fn add(&self, other: &Self) -> Result<Self, GraphError> {
        let mut out = self.clone();
        for (k, &w) in &other.entries {
            out.add_weight(k.clone(), w)?;
        }
        Ok(out)
    }

    /// Abelian group difference `self - other` (`D(S)` differentiation step).
    ///
    /// # Errors
    ///
    /// Returns [`GraphError::ArithmeticOverflow`] on `i64` overflow.
    pub fn subtract(&self, other: &Self) -> Result<Self, GraphError> {
        // MIN - MIN is representable even though -MIN alone is not.
        let mut out = self.clone();
        for (key, &weight) in &other.entries {
            let next = out
                .weight(key)
                .checked_sub(weight)
                .ok_or(GraphError::ArithmeticOverflow("zset_multiplicity"))?;
            if next == 0 {
                out.entries.remove(key);
            } else {
                out.entries.insert(key.clone(), next);
            }
        }
        Ok(out)
    }

    /// Linear filter operator: `Delta(filter(S)) == filter(Delta(S))`.
    #[must_use]
    pub fn filter<F>(&self, mut predicate: F) -> Self
    where
        F: FnMut(&K) -> bool,
    {
        let entries = self
            .entries
            .iter()
            .filter(|(k, _)| predicate(k))
            .map(|(k, &w)| (k.clone(), w))
            .collect();
        Self { entries }
    }
}

/// Full relational equijoin `A((x, y)) join B((y, z)) -> (x, y, z)` with multiplied weights.
///
/// # Errors
///
/// Returns [`GraphError::ArithmeticOverflow`] on weight multiplication or addition overflow.
pub fn zset_equijoin(
    left: &ZSet<(String, String)>,
    right: &ZSet<(String, String)>,
) -> Result<ZSet<(String, String, String)>, GraphError> {
    let mut out = ZSet::new();
    visit_join(left, right, &mut || Ok(()), &mut |(x, y, z), wl, wr| {
        let weight = wl
            .checked_mul(wr)
            .ok_or(GraphError::ArithmeticOverflow("zset_join_mul"))?;
        out.add_weight((x.to_owned(), y.to_owned(), z.to_owned()), weight)
    })?;
    Ok(out)
}

fn visit_join<'a>(
    left: &'a ZSet<(String, String)>,
    right: &'a ZSet<(String, String)>,
    charge: &mut impl FnMut() -> Result<(), GraphError>,
    emit: &mut impl FnMut((&'a str, &'a str, &'a str), i64, i64) -> Result<(), GraphError>,
) -> Result<(), GraphError> {
    let mut right_by_key: BTreeMap<&str, Vec<(&str, i64)>> = BTreeMap::new();
    for ((y, z), &w) in right.iter() {
        charge()?;
        right_by_key
            .entry(y.as_str())
            .or_default()
            .push((z.as_str(), w));
    }
    for ((x, y), &wl) in left.iter() {
        charge()?;
        if let Some(matches) = right_by_key.get(y.as_str()) {
            for &(z, wr) in matches {
                charge()?;
                emit((x, y, z), wl, wr)?;
            }
        }
    }
    Ok(())
}

/// Bilinear incremental DBSP equijoin:
/// `Delta(A join B) = (Delta A join B_prev) + (A_prev join Delta B) + (Delta A join Delta B)`.
///
/// # Errors
///
/// Returns [`GraphError::ArithmeticOverflow`] if a consolidated triple change exceeds `i64`.
pub fn zset_incremental_equijoin(
    prev_left: &ZSet<(String, String)>,
    delta_left: &ZSet<(String, String)>,
    prev_right: &ZSet<(String, String)>,
    delta_right: &ZSet<(String, String)>,
) -> Result<ZSet<(String, String, String)>, GraphError> {
    incremental_join_charged(prev_left, delta_left, prev_right, delta_right, &mut || {
        Ok(())
    })
}

pub(crate) fn incremental_join_charged(
    prev_left: &ZSet<(String, String)>,
    delta_left: &ZSet<(String, String)>,
    prev_right: &ZSet<(String, String)>,
    delta_right: &ZSet<(String, String)>,
    charge: &mut impl FnMut() -> Result<(), GraphError>,
) -> Result<ZSet<(String, String, String)>, GraphError> {
    // Each triple has at most one product per term. Narrow only their sum:
    // retracting both sides subtracts the old product twice, then restores it once.
    // Borrow tuple labels until the final change is known to be nonzero.
    let mut changes = BTreeMap::new();
    let mut accumulate = |key, left: i64, right: i64| {
        add_contribution(
            &mut changes,
            key,
            i128::from(left) * i128::from(right),
            "zset_join_sum",
        )
    };
    visit_join(delta_left, prev_right, charge, &mut accumulate)?;
    visit_join(prev_left, delta_right, charge, &mut accumulate)?;
    visit_join(delta_left, delta_right, charge, &mut accumulate)?;
    narrow(
        changes,
        |(x, y, z)| (x.to_owned(), y.to_owned(), z.to_owned()),
        "zset_join_sum",
    )
}

/// Base graph state maintained as a `Z-set` of nodes and directed arcs.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ZSetGraphState {
    /// Active node identities with multiplicity.
    pub nodes: ZSet<String>,
    /// Active directed arcs `(tail, head)` with multiplicity.
    pub arcs: ZSet<(String, String)>,
}

impl ZSetGraphState {
    /// Canonical digest of the base state.
    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        let mut encoder = CanonicalEncoder::new();
        encoder.text(PROJECTION_DOMAIN);
        encoder.u64(self.nodes.len() as u64);
        for (node, &w) in self.nodes.iter() {
            encoder.text(node);
            encoder.u64(w as u64);
        }
        encoder.u64(self.arcs.len() as u64);
        for ((u, v), &w) in self.arcs.iter() {
            encoder.text(u);
            encoder.text(v);
            encoder.u64(w as u64);
        }
        ContentDigest::sha256(&encoder.finish())
    }
}

/// One incremental delta batch at `commit_sequence`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ZSetDeltaBatch {
    /// Monotonic authority commit sequence.
    pub commit_sequence: u64,
    /// Node multiplicity updates `(node_id, delta_weight)`.
    pub node_deltas: Vec<(String, i64)>,
    /// Arc multiplicity updates `((tail_id, head_id), delta_weight)`.
    pub arc_deltas: Vec<((String, String), i64)>,
}

// Consolidate in a wider accumulator before narrowing. A permutation such
// as MAX, +1, -1 must agree with MAX, -1, +1 for the same signed batch.
fn consolidate<K: Ord, T: Ord>(
    entries: impl Iterator<Item = (K, i64)>,
    own_key: impl Fn(K) -> T,
    charge: &mut impl FnMut() -> Result<(), GraphError>,
) -> Result<ZSet<T>, GraphError> {
    let mut sums = BTreeMap::new();
    for (k, w) in entries {
        charge()?;
        add_contribution(&mut sums, k, i128::from(w), "zset_sum")?;
    }
    narrow(sums, own_key, "zset_sum")
}

// Keep the temporary map sparse even for long runs of cancelling updates.
fn add_contribution<K: Ord>(
    sums: &mut BTreeMap<K, i128>,
    key: K,
    delta: i128,
    dimension: &'static str,
) -> Result<(), GraphError> {
    if delta == 0 {
        return Ok(());
    }
    match sums.entry(key) {
        Entry::Vacant(entry) => {
            entry.insert(delta);
        }
        Entry::Occupied(mut entry) => {
            let next = entry
                .get()
                .checked_add(delta)
                .ok_or(GraphError::ArithmeticOverflow(dimension))?;
            if next == 0 {
                entry.remove();
            } else {
                entry.insert(next);
            }
        }
    }
    Ok(())
}

fn narrow<K, T: Ord>(
    sums: BTreeMap<K, i128>,
    own_key: impl Fn(K) -> T,
    dimension: &'static str,
) -> Result<ZSet<T>, GraphError> {
    let mut entries = BTreeMap::new();
    for (key, total) in sums {
        let weight = i64::try_from(total).map_err(|_| GraphError::ArithmeticOverflow(dimension))?;
        entries.insert(own_key(key), weight);
    }
    Ok(ZSet { entries })
}

impl ZSetDeltaBatch {
    pub(crate) fn consolidated(
        &self,
        mut charge: impl FnMut() -> Result<(), GraphError>,
    ) -> Result<ZSetGraphState, GraphError> {
        Ok(ZSetGraphState {
            nodes: consolidate(
                self.node_deltas.iter().map(|(k, w)| (k, *w)),
                Clone::clone,
                &mut charge,
            )?,
            arcs: consolidate(
                self.arc_deltas.iter().map(|(k, w)| (k, *w)),
                Clone::clone,
                &mut charge,
            )?,
        })
    }
}

/// One emitted view-delta tuple record.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ZSetDeltaRecord {
    /// Commit sequence that produced the delta.
    pub commit_sequence: u64,
    /// Canonical view tuple key (`arc:<tail byte length>:<tail><head>`, `out_deg:u`, or `node:u`).
    pub tuple_key: String,
    /// Non-zero signed multiplicity change.
    pub delta_weight: i64,
}

/// Canonical answer of `ALG-ZSET-001`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ZSetMaintenanceOutput {
    /// Consolidated view delta records in `(commit_sequence, tuple_key)` order, at most two per raw input.
    pub delta_records: Vec<ZSetDeltaRecord>,
    /// Incremental 2-hop composition delta count (`Delta(E join E)`), verifying bilinear circuit activation.
    pub two_hop_delta_count: u64,
}

impl CertifiedOutput for ZSetMaintenanceOutput {
    fn entries(&self) -> u64 {
        self.delta_records.len() as u64
    }

    fn encode(&self, encoder: &mut CanonicalEncoder) {
        encoder.u64(self.two_hop_delta_count);
        encoder.u64(self.delta_records.len() as u64);
        for rec in &self.delta_records {
            encoder.u64(rec.commit_sequence);
            encoder.text(&rec.tuple_key);
            encoder.u64(rec.delta_weight as u64);
        }
    }
}

pub(crate) fn input_digest(
    state: &ZSetGraphState,
    batch: &ZSetDeltaBatch,
    delta: &ZSetGraphState,
) -> ContentDigest {
    let mut encoder = query_encoder(&IDENTITY, state.digest());
    encoder.u64(batch.commit_sequence);
    encoder.u64(batch.node_deltas.len() as u64);
    encoder.u64(batch.arc_deltas.len() as u64);
    encoder.digest(delta.digest());
    query_digest(encoder)
}

/// Runs `ALG-ZSET-001` incremental view maintenance over `state` and `batch`.
///
/// # Errors
///
/// Fails closed on arithmetic overflow or budget/bound exhaustion.
pub fn zset_incremental_maintenance(
    state: &ZSetGraphState,
    batch: &ZSetDeltaBatch,
    budget: Budget,
) -> Result<CertifiedRun<ZSetMaintenanceOutput>, GraphError> {
    advance_cancellable(state, batch, budget, &|| false).map(|(_, run)| run)
}

/// Stage a complete successor and its witnessed delta together. An exhausted
/// budget or cancelled operation publishes neither the state nor a prefix.
pub fn advance_cancellable(
    state: &ZSetGraphState,
    batch: &ZSetDeltaBatch,
    budget: Budget,
    cancelled: &dyn Fn() -> bool,
) -> Result<(ZSetGraphState, CertifiedRun<ZSetMaintenanceOutput>), GraphError> {
    let mut meter = Meter::new_cancellable(&IDENTITY, budget, cancelled);
    meter.tick_n(
        "delta_tuple_updates",
        add(state.nodes.len() as u64, state.arcs.len() as u64),
    )?;
    let delta = batch.consolidated(|| meter.tick("delta_tuple_updates"))?;
    let digest = input_digest(state, batch, &delta);
    let ZSetGraphState {
        nodes: delta_nodes,
        arcs: delta_arcs,
    } = delta;

    let next_nodes = state.nodes.add(&delta_nodes)?;
    let next_arcs = state.arcs.add(&delta_arcs)?;

    let v_count = next_nodes.len().max(state.nodes.len()) as u64;
    let e_count = next_arcs.len().max(state.arcs.len()) as u64;
    let d_count = (batch.node_deltas.len() + batch.arc_deltas.len()) as u64;
    let bound_rows = bound(v_count, e_count, d_count);
    let deg_delta = consolidate(
        delta_arcs.iter().map(|((u, _), w)| (u, *w)),
        Clone::clone,
        &mut || meter.tick("delta_tuple_updates"),
    )?;
    let entries = add(
        add(delta_nodes.len() as u64, delta_arcs.len() as u64),
        deg_delta.len() as u64,
    );
    if entries > budget.max_output_entries {
        return Err(GraphError::BudgetExhausted {
            dimension: "output_entries",
            limit: budget.max_output_entries,
        });
    }
    for (_n, &_w) in delta_nodes.iter() {
        meter.tick("delta_tuple_updates")?;
    }

    // Bilinear operator: 2-hop composition delta `Delta(E join E)`.
    let two_hop_delta = incremental_join_charged(
        &state.arcs,
        &delta_arcs,
        &state.arcs,
        &delta_arcs,
        &mut || meter.tick("circuit_activations"),
    )?;
    for _ in 0..delta_arcs.len() {
        meter.tick("circuit_activations")?;
    }

    let mut raw_records: Vec<ZSetDeltaRecord> = Vec::new();
    for (n, &w) in delta_nodes.iter() {
        meter.tick("delta_tuple_updates")?;
        raw_records.push(ZSetDeltaRecord {
            commit_sequence: batch.commit_sequence,
            tuple_key: format!("node:{n}"),
            delta_weight: w,
        });
    }
    for ((u, v), &w) in delta_arcs.iter() {
        meter.tick("delta_tuple_updates")?;
        raw_records.push(ZSetDeltaRecord {
            commit_sequence: batch.commit_sequence,
            tuple_key: format!("arc:{}:{u}{v}", u.len()),
            delta_weight: w,
        });
    }
    for (u, &w) in deg_delta.iter() {
        meter.tick("circuit_activations")?;
        raw_records.push(ZSetDeltaRecord {
            commit_sequence: batch.commit_sequence,
            tuple_key: format!("out_deg:{u}"),
            delta_weight: w,
        });
    }
    raw_records.sort();
    for (idx, rec) in raw_records.iter().enumerate() {
        meter.path().text(&rec.tuple_key);
        meter.decide(1, idx as u64, rec.delta_weight as u64);
    }

    // Account for owned tuple strings and intermediate join triples as well
    // as the ordered map entries. Use a conservative maximum key size.
    let max_key = state
        .nodes
        .iter()
        .map(|(n, _)| n.len())
        .chain(state.arcs.iter().map(|((u, v), _)| u.len().max(v.len())))
        .chain(batch.node_deltas.iter().map(|(n, _)| n.len()))
        .chain(
            batch
                .arc_deltas
                .iter()
                .map(|((u, v), _)| u.len().max(v.len())),
        )
        .max()
        .unwrap_or_default() as u64;
    let working_bytes = mul(
        add(add(add(v_count, e_count), d_count), meter.operations()),
        add(256, mul(6, max_key)),
    );
    let run = meter.finish(
        &IDENTITY,
        InputShape {
            node_count: v_count,
            edge_count: e_count,
            input_digest: digest,
        },
        ZSetMaintenanceOutput {
            delta_records: raw_records,
            two_hop_delta_count: two_hop_delta.len() as u64,
        },
        &bound_rows,
        working_bytes,
    )?;
    if cancelled() {
        return Err(GraphError::Cancelled);
    }
    Ok((
        ZSetGraphState {
            nodes: next_nodes,
            arcs: next_arcs,
        },
        run,
    ))
}

#[cfg(test)]
mod regression_tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn bilinear_join_respects_tight_operation_budget() -> TestResult {
        let mut state = ZSetGraphState::default();
        for i in 0..200_u32 {
            state
                .arcs
                .add_weight((format!("in_{i}"), "hub".into()), 1)?;
        }
        let batch = ZSetDeltaBatch {
            commit_sequence: 1,
            node_deltas: Vec::new(),
            arc_deltas: (0..20_u32)
                .map(|j| (("hub".into(), format!("out_{j}")), 1))
                .collect(),
        };
        let err = zset_incremental_maintenance(&state, &batch, Budget::new(100, 100));
        assert!(matches!(
            err,
            Err(GraphError::BudgetExhausted {
                dimension: "operations",
                limit: 100
            })
        ));
        Ok(())
    }
}
