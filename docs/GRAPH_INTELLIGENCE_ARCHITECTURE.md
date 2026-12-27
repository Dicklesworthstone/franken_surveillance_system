# Certified graph intelligence architecture

**Document class:** normative graph design
**Revision:** 1
**Date:** 2026-08-31
**Machine registry:** [`../architecture/graph_algorithms.json`](../architecture/graph_algorithms.json)

## 1. Graphs are operational, not decorative

FSS contains several different graphs whose algorithms directly affect observability, association, investigation, resilience, and cost. Putting data in a graph database is not the insight. The insight is to define exact projections, snapshot semantics, deterministic choices, complexity bounds, and proof/witness artifacts for each decision.

## 2. Projection families

### Sensor topology graph

Nodes: cameras, microphones, drones, network links, power sources, gateways, archive endpoints.
Edges: connectivity, shared failure domain, power dependency, bandwidth route, credential/account dependency.

The daemon's live coverage tracker receives one primary-zone declaration per
sensor from `DaemonSupervisor::refresh_live_coverage_topology`. It checks cancellation,
capacity and the expected generation first. On a current or explicitly empty
publication, an exact ordered match of all declarations and active unit
weights can reuse that publication. This check walks the inputs in linear
time with constant extra space. Reordering or duplicates take the normal
set-union path. A change to an inactive declaration still changes the graph.

Stale results cannot serve a read. Even a single injected retraction to zero
invalidates the publication until the drift guard reconstructs it. Failed
repairs preserve the committed inputs and the need for repair. For changed
inputs the tracker verifies the coverage witnesses before deriving both
weighted graphs from the same sensor and zone identities. The bridge graph
keeps all declared uplinks. The weighted graphs omit uplinks to sensors
without active coverage. All zones remain present, including zones with no
path from the plane. A missing solver answer invalidates the candidate.

`COST-GRAPH-001` accounts for each run of `ALG-BRIDGE-001`, `ALG-DOM-001`
and `ALG-GH-001`. Changed inputs still pay for the full solvers. RC-T11
compares seven result and decision digests over 1,000 deterministic edits
with the pre-change trace. It records p95 and the maximum separately and
fails at p95 of 2,000 microseconds or more. This fixture alone cannot
establish deployment latency or authorize an action. The tracker is
derived in memory. Restarting rebuilds it from the current declarations
and verified storage projection without a persistent format migration.

### Spatial visibility graph

Nodes: cameras, poses, zones, surfaces, portals, occluders, coverage cells.
Edges: sees, overlaps, can-transition, occludes, bounded-by, adjacent-to.

### Track and association graph

Nodes: detections, tracklets, tracks, appearance/pose observations, event candidates.
Edges: temporal continuation, cross-camera candidate, mutual exclusion, corroboration, contradiction.

### Event/evidence causal graph

Nodes: source capsules, observations, hypotheses, events, policy decisions, alerts, operator outcomes.
Edges: supports, contradicts, derived-from, caused-by, supersedes, verified-by.

### Object/custody graph

Nodes: media chunks, manifests, archive roots, repair symbols, replicas, deletion tombstones.
Edges: contains, repairs, replicates, supersedes, reachable-from.

### Runtime/obligation graph

Nodes: regions, tasks, waits, leases, permits, transfers, external effects.
Edges: owns, waits-for, blocks, must-drain-before.

Each projection has an ID, source high-water mark, authority scope, schema epoch, directedness/multiedge/weight semantics, and stale-result policy.

### Mission, investigation, and decision graph

Nodes: missions/objectives, situation/frame revisions, knowledge cells, cases, hypotheses, probes,
evidence handles, affordances, plans, effects, obligations, findings, episodes, and learning
proposals. Edges preserve basis, support, contradiction, invalidation, discrimination, enablement,
preparation, verification, supersession, and outcome attribution. This projection supports minimal
why/why-not subgraphs, invalidation propagation, critical path, and evidence-minimality.

### Multi-agent work graph

Nodes: agent sessions, immutable workspace revisions, work claims, private branches, shared
findings, disagreement records, handoff roots, and obligations. Edges capture owns, claims,
conflicts-with, depends-on, delegated-to, merged-from, and resumes-from. It is used to prevent
duplicate work and expose coordination bottlenecks; a work claim never conveys effect authority.

### Context and active-perception hypergraph

Hyperedges connect candidate evidence/probes to the hypotheses, decisions, coverage domains,
privacy exposures, costs, and deadlines they affect. Set-cover/submodular, matching, and constrained
flow operators choose bounded context or observations while retaining contradictions, protected
high-loss hypotheses, active obligations, and hard clamps.

## 3. Storage tiers

- tiny hot adjacency inline with the entity projection;
- recent mutable deltas in bounded sorted blocks;
- cold stable adjacency in sealed compressed runs;
- immutable historical generations retained by policy;
- specialized columnar relations for common joins;
- factorized representations where path expansion would explode.

No one representation is required to serve all degree distributions and workloads. Optimized storage sits behind a reference ordered-map graph oracle.

## 4. Stable identities and views

External identities are stable and never recycled. Internal handles are generational so stale references fail. Algorithms operate over immutable `Arc`-shared snapshot views; cloning a view is O(1), not a deep graph copy.

A view pins its backing generation. Any live iterator that promises fail-fast mutation behavior carries a revision and returns the registered invalidation error. An exported numeric view freezes/version-pins its storage; growable backing allocations cannot be exposed.

## 5. Canonical graph semantics

Every algorithm declares:

```text
algorithm_id
projection_id
anchor
directedness_and_multiedge_policy
weight_and_numeric_policy
tie_break_policy
output_order
complexity_bound
resource_budget
stale_result_policy
reference_implementation
```

Equal-cost/equal-score answers are operationally meaningful. Tie-breaking can use stable insertion sequence, external identity, edge identity, or an explicit lexicographic key. Hash iteration is never a policy.

Every planning-relevant run emits a `GraphAlgorithmWitness` containing `n`, `m`, observed operation counts, budget, selected decision path, output digest, and generation identities.

## 6. Algorithm families

### Dynamic connectivity and reachability

Use for current zone reachability, network partition detection, archive route availability, and whether an approaching subject can move from one observed portal to another.

### Articulation points, bridges, dominators, cuts

Identify camera/network/power single points of failure; zones whose observation depends on one sensor; portals dominating all approach paths; minimal sensor sets whose loss creates a blind corridor.

### Shortest, k-shortest, and temporal paths

Generate physically plausible cross-camera transition hypotheses, alternate routes, and incident reconstructions. Temporal paths use interval travel bounds and reject impossible ordering.

### Bipartite matching, min-cost flow, and k-best assignments

Associate tracklets across cameras while respecting mutual exclusion, travel time, appearance, pose, and uncertainty. Retain k-best/Murty-style alternatives when ambiguity matters instead of collapsing immediately to one identity.

### Max-flow/min-cut and Gomory-Hu structures

Quantify observation redundancy, network/archive capacity, and minimal cuts. Gomory-Hu-style all-pairs cut summaries can support rapid “what failures separate this zone?” queries on stable undirected projections.

### SCCs, cycles, condensation DAGs, and topological order

Detect dependency loops in jobs/effects/replication, reason about strongly coupled failure domains, and schedule plan DAGs.

### Spanning forests and Steiner-like design

Propose low-cost connectivity/coverage infrastructure while preserving explicit approximation bounds. A recommendation never becomes installation truth without geometry and site constraints.

### Facility location, set cover, and submodular selection

Choose camera placements, active observations, thumbnails, model invocations, or evidence items that maximize marginal coverage/information under cost. Greedy/submodular methods emit approximation and stopping witnesses.

### PPR, centrality, communities, and attention

Rank evidence or sensors for investigation. These are advisory and can never authorize an effect. Centrality results are especially sensitive to projection and normalization and must state both.

### d-separation and causal graph queries

Test whether purported independent evidence shares a modeled causal path, whether a confounder can explain corroboration, and which observations could resolve ambiguity. The graph is a declared model, not proof of real-world causality.

### Graph hashing/isomorphism

Detect repeated topology/configuration shapes, cache specialized kernels, and compare deployment structures. Hash collision or heuristic isomorphism cannot establish identity without verification.

### Hypergraph/factor graph reasoning

Some evidence relations involve many participants: one archive root contains many chunks; one calibration factor connects many poses; one policy rule covers many zones. FSS preserves such factorization rather than exploding every relation into pairwise edges when that changes cost or semantics.

## 7. Incremental standing predicates

Important predicates update from `EvidenceDeltaBatch` rather than full scans:

- active tracks per zone;
- plausible cross-camera continuation edges;
- uncovered/undercovered cells;
- sensor failure cuts;
- archive objects below replication/retrievability policy;
- event hypotheses with new contradiction/support;
- unresolved obligations and wait cycles;
- privacy deletion reachability.

Incremental results are periodically checked against full reference recomputation.

## 8. Authorization before expansion

Capability scope is compiled into the projection before traversal. An agent authorized for one site/zone cannot infer hidden nodes through degree, counts, path existence, cut size, or absence. The witness names the authorized projection root.

## 9. Factorized query execution

Queries such as “all plausible routes from any perimeter detection to any door supported by any camera overlap” can create enormous intermediates. The planner uses worst-case-aware join ordering and factorized sets; it materializes only when the output contract requires it. Every optimization has a simple relational/graph reference oracle.

## 9.1 Agent-facing graph products

The graph layer does not return an opaque neighborhood dump to an agent. It publishes bounded
products with ordinary cognitive contracts:

- `SituationCapsule` attention/affordance candidates cite the exact projection and algorithm witness;
- `WorldEnvelope` alternatives are represented as branch-relative graph deltas over one pinned base,
  so the system can compute common invariants, world-specific paths/cuts/assignments, and the set of
  actions robust across every protected material branch without cloning a complete graph per world;
- `controlEnvelope` construction uses set intersection, dominance, cut/reachability, and sensitivity
  witnesses to distinguish robust actions from branch-conditional actions and information probes;
- `explain` returns a minimal sufficient evidence/decision subgraph plus priced expansion handles;
- `InvestigationCase` probes state which hypotheses and predicted observations each graph action
  discriminates;
- context selection records candidate universe, marginal gain, protected items, omissions, and stop
  reason in the semantic-compression receipt;
- multi-agent coordination exposes work-claim conflicts, dependency critical paths, and uncovered
  tasks without revealing unauthorized nodes or counts;
- handoff validation checks that every referenced case/plan/obligation/evidence node closes under
  the authorized projection.

Centrality, community, link prediction, and learned graph signals remain advisory. They can rank
attention or suggest a probe, but cannot turn an `estimated` proposition into `known`, certify
absence, or authorize an effect.

### Request-owned graph search (FSS-167)

Build the caller's projection with `ImmutableGraphProjection::build_for_query`.
The lower-level `build` retains owner audit counts. Keep those records in
custody. The snapshot catalog applies the visibility boundary again before
publication. Acquire a current view and use `run_factorized_query_on_snapshot`
for evidence or spatiotemporal pattern searches. The planner's direct
projection methods are for owner-side reference and replay. They cannot
check whether a catalog has since withdrawn a grant.

Restricted readers get `ScopeLimited` even when no entity matched the
restriction. This prevents an empty hidden set from becoming an absence
oracle. The independent coverage uncertainty flag survives projection and
restart. Hidden counts are withheld. Side inputs outside the visible
domain are refused before solving. Reacquire a view after republication,
even if its content digest is unchanged. Reauthorize after scope drift.
Retries after cancellation start from the same pinned inputs.

The canonical absence field retains tags 1 and 2 unchanged. Tag 3 carries
one canonical boolean for independent coverage uncertainty. Older readers
reject this tag. Upgrade readers before exchanging restricted projections
or receipts and rebuild derived views from the authorized anchor. Never
downgrade tag 3 to a complete view or a numeric zero.

Run `scripts/e2e/fss_167_capability_expansion.sh` to compare a reference
join with authorized search, vary hidden topology, withdraw grants and
cancel at every observed checkpoint. Visible membership checks use binary
search per supplied identity. Sealing an owner projection for a narrower
view recomputes its digest over the visible graph. The join retains its
registered work and output counters. This proof covers graph-relational
search only. The separate FrankenSearch import remains subject to its own
admission and retrieval tests.

### GRAPH-INV-001

The [one-anchor rule](GRAPH_ANALYTICS_AND_SENSOR_MESH.md) applies even when
two histories have identical state roots. An authorized execution receipt
carries the anchor, history root, projection generation and catalog publication
number. For a certified run, use `receipt.witness()` to retain those bindings
in the witness projection identity. A new publication invalidates earlier
views even if the projection bytes match.

For temporal reachability, the owner first commits
`TemporalNetwork::record_digest(&basis)` as a cognition object in the
`temporal_projection` family. It covers the full directed schedule and
contract. Each projected node commits to the selected object revision, so
identical schedules with different validity windows yield distinct witnesses
even within one batch. A minimum edge weight cannot
reconstruct the waits, horizon, departure windows or upper travel bounds.

1. Verify the durable journal head under the owner's storage authority.
   Hold its borrowed `authoritative_ledger()` handle for the operation.
   Supply that handle, the exact contract and evaluation instant in
   `TemporalRead`. A pending append requires reconciliation.
2. Call `GraphSnapshotCatalog::publish_temporal` with the head batch, object
   ID and the already authorized schedule. The object must appear exactly
   once in this batch and remain valid at the evaluation instant. If scope
   hides any endpoint, publish an independently approved narrower record.
3. Acquire the current `G_time` view. Pass a fresh `TemporalRead` in place
   of the old network argument to `run_temporal_reachability_on_snapshot`.
   Reacquire and republish after any head change. Reopening a generic
   projection alone cannot restore a schedule. The direct algorithm remains
   available for reference calculations outside the authorized boundary.

Publication hashes the batch and schedule, then orders visible records in
`O((n + m) log(n + m))` time and linear space. Each view shares the network.
Execution compares the current roots and validity before the registered
integer interval fixpoint runs. Its budget covers propagation, interval
composition, pruning, structural scans and output. A no-path classification
describes this schedule only. Coverage remains uncertified.

WP-170 can replay `ref-12-graph-anchor.log` with
`python3 scripts/e2e/graph_anchor.py --verify FILE`. Twelve committed
revisions exercise journal reopen, rebuild and an independent integer
oracle. This proof covers derived schedules in local journals. It confers
no world-fact, effect, deployment or release authority.

### GRAPH-INV-002

The [graph type rule](GRAPH_ANALYTICS_AND_SENSOR_MESH.md) applies before
the solver runs. A temporal edge weight alone omits departure windows and
wait bounds. Both static conversions refuse `G_time`. Use the committed
temporal path above for these queries.

For `ALG-BRIDGE-001` each undirected pair must have exactly one relation
if present. Earlier conversions silently merged parallel relations, which
could turn two independent links into one apparent bridge. Recompute
affected results. The strict builder now reports `GraphError::ParallelEdge`
and returns no analysis. A caller needing a single relation must obtain a
new authorized projection with that explicit scope. An unweighted bridge
answer says nothing about capacity or elapsed time.

The builder sorts at most the admitted node and edge counts and rejects
duplicates before the linear traversal. The receipt's `witness()` preserves
the actual projection identity. Replay `ref-13-graph-type.log` with
`python3 scripts/e2e/graph_type.py --verify FILE`. The fixture enumerates
all 64 simple labeled four-node graphs and compares rooted cuts, bridges,
unreachable nodes and separations to the deletion oracle. Its coverage
remains uncertified and its results grant no effect authority.

### GRAPH-INV-003

The [canonical choice rule](GRAPH_ANALYTICS_AND_SENSOR_MESH.md) requires an
explicit order for equal answers. For global assignments, sort both sides
by stable identifier bytes. Minimize the configured objective, then compare
right-hand choices in left-hand order with unmatched last. Maximum
cardinality minimizes missed items before pair cost. Priced matching
includes both missed-item charges. Costs use checked integer arithmetic.

To migrate an authorized caller, build the complete `AssignmentProblem`
with disjoint endpoint IDs. Commit its `record_digest(&basis, policy)`
as an `assignment_projection` cognition delta. Call
`GraphSnapshotCatalog::publish_assignment` with that batch and object,
then acquire the directed `G_assoc` view. Both assignment runners now take
a fresh `CommittedGraphRead` in place of a caller-supplied matrix and policy.
The raw solvers remain available for offline comparisons. A generic view
cannot supply the record. If the head, history, basis, validity or scope
changes, reacquire a current authorized view before retrying. Rebuild from
authorized inputs if any endpoint is hidden. Never silently delete a row.

The typed association graph ranks individual candidates by simultaneous
visibility contradiction, integer cost and edge ID. Policy v3 measures
the margin between the first two viable candidates before taking the
display prefix. A zero margin stays unresolved at `k=1`. Protected rows
survive the cutoff. Recompute earlier decisions from their pinned inputs.
The wire versions are unchanged. A candidate that disagrees with its
embedded directed edge now fails decoding.

For `n` endpoints the single solver emits at most `n` entries. The
prefix solver uses at most `1 + k*n` solves and emits at most `k*n`
entries. The typed ranker scans `m` visible candidates and sorts in
O(m log m) time. Replay `ref-14-graph-choices.log` with
`python3 scripts/e2e/graph_choices.py --verify FILE`. This checks both
solvers against enumeration on all 16 two-by-two domains under both
policies. The answers carry no absence certificate or effect authority.

### GRAPH-INV-005

The [graph contract](GRAPH_ANALYTICS_AND_SENSOR_MESH.md) requires an exact
coverage witness for each negative. Use
`projection_runner::absence::review_on_snapshot` on a current catalog view.
It answers one structural question at a time.

| Directed graph | Question | Independent check before certifying a negative |
|---|---|---|
| `G_phys` | Can any directed path connect the endpoints, including zero hops? | Breadth-first reachability over adjacency |
| `H_vis` | Does a visibility factor point to this `cell/` node via `covers_cell`? | Incoming edge scan |
| `G_assoc` | Does this tracklet participate in any candidate association? | Scan both endpoints, including ambiguous candidates |
| `G_evidence` | Does any direct `supports` edge point to this hypothesis? | Incoming support scan |

The publisher computes `coverage_domain()` over canonical graph content before
attaching coverage. The predicate binds the exact `ContractBasis`, question
and publication number. The issuer must establish continuous complete
coverage of that singleton domain at the exact anchor and authority
generation. Only then may the publisher commit the witness digest.
The review checks the supplied witness against that commitment. A new
publication, changed scope, history or contract requires fresh review.
Withhold the negative if any input is missing or the search is partial.
Reauthorize after withdrawal and retry cancelled work from a current view.

`Match` preserves the submitted coverage boundary. A candidate path says
nothing about current access, and a visibility factor says nothing about
actual detection. A negative is local to the projected predicate. Every
result leaves other possible worlds and all effect decisions open.
The v1 plan and publication bytes remain unchanged. Migrate callers of
the old `certifies_absence` helpers to `is_exhaustive_empty()` on the plan
and `coverage_declared_complete` on publication for structural checks only.

The review reserves `4 × (nodes + edges) + 1` visible record operations
outside the registered solver. Ordered sets keep additional work within
`O((n + m) log(n + m))` time and linear space. The route solver uses checked
integer lengths and refuses parallel arcs. Relational existence coalesces
duplicate pairs while preserving every edge in the domain digest.

For WP-170, run `python3 scripts/e2e/graph_absence.py` to emit the ordered
JSONL evidence or use the reference lane's `ref-11-graph-absence.log`.
Run the same command with `--verify FILE` against matching sources. The
verifier regenerates every decision and checks the algorithm registry,
policy, work bounds and witness schema. This synthetic proof leaves
INT-FNX-001, deployment performance and native release gates open.

### GRAPH-INV-006

The coverage planners answer which requested zones have retained support
from a selected sensor. A positive count supports a sensor–zone pair.
Zero counts and requested zones without records stay visible as gaps.
Historical support gives no assurance that a sensor can see the zone now.

To migrate an authorized caller, construct `set_cover::RetainedCoverage`
from a `SensorCoverageProjection`, the full target list, mandatory and
excluded sensors and a selection limit. For weighted selection call
`with_costs` before committing. Commit `record_digest(&basis)` as the
payload digest of a `coverage_projection` cognition delta. Use
`GraphSnapshotCatalog::publish_coverage` and acquire the undirected
`H_vis` view. Both snapshot runners take a fresh `CommittedGraphRead`
in place of a caller-supplied problem. Reacquire after a head, basis,
validity or scope change. If a required identity is hidden, rebuild
under an authorized scope. A priced objective cannot run unpriced.
The offline solvers retain their explicit inputs.

The witness counts sensors and requested zones as nodes and positive
memberships within the objective as edges. The publication also binds
the plane root, sensor links, other observations and the exact object
revision. After selection the solvers check original memberships,
including every reported gap, in at most `n × e` membership probes
for `n` sensors and `e` targets. Each probe consumes work. Cancellation,
budget exhaustion or disagreement returns no solution. A greedy miss
leaves the question of feasibility open. Exact enumeration accepts up
to 20 optional eligible sensors. Neither method grants effect authority.

For present visibility, use the native factors. Policy v3 treats a
detection probability at or below its uncertainty as having no positive
lower bound. This conservative check supplements the existing coverage,
health, calibration and validity requirements. The lossy camera–cell
view can propose candidates only. Even a complete parent cannot pass an
absence certificate through that projection. A restricted native view
retains that restriction across updates, including an intervening gap
and serialization. To recover full coverage, rebuild from the complete
authorized factors. Recompute prior decisions under v3 from the original
factors. The wire format is unchanged.

For WP-170, run `python3 scripts/e2e/graph_coverage.py --verify FILE`
against `ref-15-graph-coverage.log` from the reference lane. Replay
checks both greedy paths against all 16 two-sensor, two-zone incidence
patterns with unit prices and utilities where applicable. In two further
cases A covers zones 0–3, B covers 0, 1 and 4, and C covers 2, 3 and 5.
Greedy A+B leaves zone 5 open even though B+C covers all six. This
synthetic proof leaves field calibration and INT-FNX-001 open.

### GRAPH-INV-007

“Incremental maintenance from observation capsules must be equivalent to a full rebuild at the same anchor.
Every projection names its source high-water mark and deterministic update order.”
[GRAPH_ANALYTICS_AND_SENSOR_MESH.md](../GRAPH_ANALYTICS_AND_SENSOR_MESH.md)
and [its mirror](GRAPH_ANALYTICS_AND_SENSOR_MESH.md) have SHA-256
`5d81ca5d02e107ed30cd46a8e483af65e2033883587ee0f64bc450f3c11051ef`.

Use `fss_projection_store::snapshot::graph_replay::GraphReplay` with a
fresh owner-supplied `GraphRead` for each call. It starts at verified
genesis of a v1 durable reference ledger. Each step applies one FSS-107
page to a private MVCC snapshot, follows its signed changes, and compares
the resulting graph with a complete export before advancing the watermark.
No-op commits advance history too. The witness binds both watermarks, the
batch, exact ContractBasis and authority generation. A step describes a
historical prefix. Only `current` at the exact verified head yields the graph.
The epoch-ledger test also checks the store's last five retained transitions.
That test does not extend the durable cursor API to v2.

The complete incidence export requires access to all source planes in
`G_evidence`. Revocation or redaction blocks the read. Reconcile a pending
append with the ledger owner. For a fork, generation change, missing
history or divergent state, rebuild from verified genesis. Cancellation,
invalid bytes, overflow and exhausted budgets leave the prior prefix intact.
Renew the read before retry. Signed multiplicities are bookkeeping. A zero
sum conveys no coverage guarantee, negative evidence or effect authority.

`ALG-ZSET-001` v2 groups duplicate signed updates with a wide accumulator
and checks the final i64 range. It sorts changes by commit then tuple key.
Source IDs use `src:<relation byte length>:<relation><source>`, targets use
`dst:<target>`, and arc keys use `arc:<tail byte length>:<tail><head>`.
Discard cached v1 keys and rebuild from typed edge tables. Existing ledger
and MVCC bytes remain readable. Recreate standing predicates from their
original definitions and replay contiguous commits for v2 receipts.

At most twice the raw input tuple count can be emitted for nodes, arcs and
outgoing degrees. Every insertion and retraction must fit. The algorithm
charges tuple work and join activations, including matching pairs, which
can grow quadratically. The owner separately limits canonical page bytes,
resolved bytes before decoding, and edges for full export. Fetch limits
belong to the resolver. Full export scans all retained edges and uses
ordered maps. The owner checks the committed journal tail at the read
boundary. Full history replay remains a separate check. The algorithm
witness alone does not measure that I/O or the cost of rebuilding the store.

For WP-170, run `python3 scripts/e2e/graph_rebuild.py --verify FILE` on
`ref-16-graph-rebuild.log`. The verifier replays all 20 prefixes, checks
each against genesis replay and independently reconstructs each signed
change. The cases include weighted incidence, colliding delimiters,
event revision and a final heartbeat. This synthetic reference proof
leaves INT-FNX-001 and field qualification open.

### GRAPH-INV-008

“Every planning-relevant execution emits a `GraphAlgorithmWitness` naming inputs, policy, observed
work, stop reason, output digest, and decision-path digest. An answer without a witness is advisory
at most.”
[GRAPH_ANALYTICS_AND_SENSOR_MESH.md](../GRAPH_ANALYTICS_AND_SENSOR_MESH.md)
and [its mirror](GRAPH_ANALYTICS_AND_SENSOR_MESH.md) have SHA-256
`5d81ca5d02e107ed30cd46a8e483af65e2033883587ee0f64bc450f3c11051ef`.

Borrow `receipt.witness` alongside `receipt.result` on every authorized
snapshot run. The proof names the universe, projection digest and publication.
The factorized planner also retains its plan receipt. A route or join that
finds nothing still needs the separate coverage check in GRAPH-INV-005.

To reuse an external proof, rerun the query on the current authorized view
and pass the proof to `verify_for_planning` on the new receipt. This checks
the scope, publication, history, committed batch, contract basis and validity
at the owner's read time. The complete witness must match, including work,
decisions, input and output. Consume the local answer returned by
`WitnessUse::Witnessed`. Missing proof yields `AdvisoryOnly`. A bare projection
cannot establish committed record provenance. On mismatch, expiration or
cancellation, reacquire the view and run again within budget. No outcome
grants effect authority, changes the underlying evidence or certifies absence.

The v1 witness codec and algorithm IDs are unchanged. The graph CLI emits
the core JSON encoding, including `errorBound`. Reissue older CLI payloads
that omitted this field and older absence proofs that named only a universe.

The agent graph target accepts bridge analysis on undirected sensor coverage
and device failure incidence. It accepts strongly connected components (SCC)
on directed evidence claims and plan obligations. `fss graph claims` now
defaults to SCC. For `query --target graph`, envelope and MCP requests over
directed data, supply `ALG-SCC-001` explicitly. A bridge request there is
refused. Only bridges consume a root. The weighted community diagnostic
remains approximate and advisory.

Rebuild failure queries with the `failure-incidence:v2` projection. A
site and a failure domain, or a sensor and a zone, have a symmetric
membership relation. Repeated observations contribute weight to that
membership. They cannot establish independent physical links. The earlier
directed coupling view cannot be reused as an undirected bridge proof.

Read fields through the receipt and borrow or clone nested results. Standalone
metered and bridge runs still allow moving the answer out, while the solver
owns its measurements. Issuance checks the original answer by re-encoding it,
which costs one pass and a temporary buffer proportional to the encoded answer.
The attached witness retains a copy of the bounded counter map. Algorithm
peak bytes describe solver work and exclude this serialization.

Counter validation checks the declared work dimensions and completed run.
The general meter charges the sum of the counters. Bridge DFS charges only
node visits and adjacency scans. A successful bounds check alone cannot
authenticate a result. Run `python3 scripts/e2e/graph_witness.py --verify PATH`
against the reference lane's `ref-17-graph-witness.log`. It reopens a
synthetic journal at twelve prefixes, compares with the independent temporal
oracle, and exercises twelve proof substitutions per prefix, expired reads,
stale publications, missing proof and insufficient budgets. This evidence
covers the reference path and makes no field or release claim.

## 10. Adversarial graph corpus

Qualification includes:

- empty/singleton/disconnected graphs;
- paths, cycles, stars, grids, cliques, lollipops, barbells;
- power-law hubs and high parallel-edge multiplicity;
- equal-weight diamonds and massive tie sets;
- zero/negative/overflow/NaN weights as allowed by policy;
- temporal interval boundary cases;
- dense bipartite ambiguous matching;
- graph mutation/invalidation schedules;
- capability boundary and side-channel fixtures;
- malformed serialized graphs and repair damage;
- incremental retraction storms;
- factorized-query worst cases.

## 11. Forge-style specialization

Frequently executed projections with stable schema/shape may compile to generated, monomorphic Rust kernels. The generator input, source output, toolchain, and reference digest are deterministic. Generated code remains safe Rust and is never produced at runtime. Specialization is selected only inside its proven shape region and compared against the generic oracle.

## 12. Admission rule

No graph algorithm enters a decision path until:

- semantics and tie-breaks are registered;
- differential tests pass against the reference/oracle;
- adversarial families and budget cancellation pass;
- snapshot/view invalidation is correct;
- complexity witnesses are stable and within registered bounds;
- capability noninterference passes;
- incremental/full equivalence passes where applicable;
- output serialization and repair round-trip;
- performance benefit is demonstrated before replacing the simple path.
- agent explanation/context products reproduce from their graph witness and preserve critical items;
- possible-world graph branches reproduce, share one pinned base, and preserve every protected residual;
- robust/conditional/probe control classifications replay from the named WorldEnvelope and graph witnesses;
- work-claim and handoff projections remain non-authoritative and capability-noninterfering;
- value-of-information/context selection is compared with exhaustive small-instance oracles and held-out task outcomes.
