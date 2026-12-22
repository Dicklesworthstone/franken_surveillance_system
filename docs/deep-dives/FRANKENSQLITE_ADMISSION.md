# FrankenSQLite assimilation admission status (bead fss-x4a.27.52)

This companion to `FRANKENSQLITE.md` maps twelve design concepts to FSS.
The table records the original design review. Its “admitted” labels describe
local concepts only. The mechanism rows in `architecture/franken_imports.json`
govern dependency admission.

| Deep-dive mechanism | FSS landing site | Evidence | Status |
|---|---|---|---|
| §2 one canonical version axis for authoritative facts | `EvidenceDeltaBatch` universe: ordered batches, per-object generations, `apply_deltas` monotonicity + `state_root` | `fss-core` evidence module (append/replay/snapshot_at contracts; `evidence_delta_batch` three-way schema realization) | admitted |
| §3 read witnesses (plans record what they relied on) | `CoverageWitness` + read/write witnesses on semantic plans (negative-read gate) | `CoverageWitness` certifies-absence machinery (`require_certified_absence`), witness digests on deltas | admitted |
| §4 negative reads as first-class predicates | `NegativeEvidenceLedger` + `CoverageWitness` requirement | `negative_evidence.rs` (entries, certification, ledger; coverage continuity classes) | admitted |
| §5 hierarchical witnesses permit safe refinement | anchor-pinned derived state + snapshot-at replay | `snapshot_at(sequence)`, replay reproduces terminal anchor (proven in ingest tuya sim contract) | admitted |
| §6 SSI-style dangerous-structure detection | work-claim conflicts + plan invalidation on basis/anchor drift | ERR-AGENT-WORK-CLAIM-CONFLICT, stale-basis refusal (proven for both supersessions in contract_basis tests) | admitted |
| §7 deterministic commit combining | canonical batch ordering (`is_canonically_ordered`, sort keys) + digest self-consistency | contract_basis/evidence tests; batch digest = computed digest | admitted |
| §8 semantic merge ladder | drift repair via typed reconciliation (bead graphs, not silent merges) | `fss-ledger` reconciliation test modules (journal/durable), `repair.rs` | admitted |
| §9 savepoints = staged semantic work | prepare/commit effect split (alert/export/deletion/repair prepare-commit pairs) | capability registry CAP-*-PREPARE/COMMIT rows; effect registry reversibility table | admitted |
| §10 exact numeric ordering is a correctness surface | stable sort keys + generation newtypes (never renumbered) | `sort_key` ordering pinned in evidence tests; stable-ID discipline | admitted |
| §11 recovery is part of the transaction contract | crash-first journal + durable ledger with typed reconciliation | `crash_defects_contract.rs`, `durable_batch_id_reuse_contract.rs`, recovery modules | admitted |
| §12 conflict summaries preserve safety history | tombstoned supersession + negative-evidence retention | tombstone contracts; deletion preserves negative evidence | admitted |
| §13 canonical vs derived data | authority/cognition/effect plane separation (ADR-0001) | semantic plane checker (63 types mapped, doctests verified); `agent_abstraction_stack` typed tower | admitted |

## Deliberately rejected imports (§17) — verified

"Store FSS metadata in SQLite" as the transplant target: the ledger is
first-party pure Rust (`fss-ledger` journal/durable format), no embedded
database engine, no foreign runtime. Physical-world transactionality is
never claimed (battery-cam honesty invariants pin this).

## Agent revisions remain planned (fss-x4a.27.46)

`INT-FSQL-001` covers `IMP-FSQL-BOCPD-001`, `IMP-FSQL-COMBINE-001` and
`IMP-FSQL-MVCC-001` in `scripts/int_gate_verifier.py`. The separate
`IMP-FSQL-AGENT-001` row requires ledger admission followed by independent
`GATE-115` proof for `fss-agent-session`. No sibling crate or feature is enabled.

On 2026-12-19 the source census sampled commit
`2c3ce9fe8289eb56e0caf18463e1a630dc94ca40` of `frankensqlite`.
The `fsqlite-mvcc` candidate defaults to `native`. Pinning this sample
does not complete the release closure in `docs/dsr/franken_surveillance_system.yaml`.
The owner must reconcile the August license entry with the sampled
`MIT License (with OpenAI/Anthropic Rider)` header before admission.

| Sample | Symbols | SHA-256 |
|---|---|---|
| FSS `architecture/franken_imports.json` | import registry | `009e0fd4c33913c7f46ce88c7fb6498c0af7d13000558bbf2f269781c216cb3f` |
| sibling `LICENSE` | license text | `32a82e0a5754e72e51fae44b65a936c831c07376f21c90f5fb9e76897fcc3509` |
| `crates/fsqlite-mvcc/src/witness_objects.rs` | `EcsReadWitness`, `EcsWriteWitness` | `e959ec1cb3dbdee1e7f776303259e60b8a3ee472c742baad3c1ac68a775dbd6b` |
| `crates/fsqlite-mvcc/src/witness_publication.rs` | `WitnessPublisher` | `ba1bdd036d6b16e70566a10f9670ce46ff60cb9b39e0eee2b8c3467f2b672d85` |
| `crates/fsqlite-mvcc/src/commit_combiner.rs` | `CommitSequenceCombiner` | `6691835ba16b0879d93606f86ac765e98af19088120537b9bfe0c546a7507468` |

### Local reference checks

Run `bash scripts/e2e/schema_agent_session_v1.sh` and
`bash scripts/e2e/schema_agent_session_capsule_v1.sh` for refresh grant
conservation, immutable identity, componentwise epoch ordering and exact
invalidation witnesses. A changed anchor must advance the commit sequence
and preserve or advance every generation. A debt ID names the action exactly,
before the first `: ` separator. Snapshot comparisons alone cannot establish
that an append used the current parent. The journal checks that parent.

Run `cargo test --locked --offline -p fss-reference --lib competing_workspace_writers`
to exercise both writer orders, rejection of stale writes, retries after
restart and historical reads. The v1 encoding stays unchanged. Invalid
revisions require an explicit rebase or repair. Never rewrite retained
history to pass a stricter check.

Keep the direct dependency inactive until the reviewed closure, sealed
differential replay across all entity histories, fault and resource evidence,
migration and rollback proofs and controlled qualification are available.
