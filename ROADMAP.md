# Franken Surveillance System roadmap

This roadmap is an implementation-order guide. The bead graph, normative architecture, stable registries, qualification lanes, and release gates remain authoritative. A checked box means a reference capability exists. It does not imply production qualification. For installed behavior and the evidence still required, see the [December 22 review](docs/REALITY_CHECK_BRIDGE_PLAN.md).

The accepted [Blender twin integration plan](BLENDER_TWIN_INTEGRATION_PLAN.md) is the
detailed companion for existing-model import, automatic camera registration, world
tracking, and predictive handoff. Its [implementation crosswalk](docs/BLENDER_TWIN_IMPLEMENTATION_TASKS.md)
links the work to existing FSS requirements and beads without changing their status.

## Phase 0 — Constitutional repository and deterministic kernel

- [x] Rust 2024 workspace on the pinned toolchain.
- [x] Workspace-level prohibition of memory-unsafe Rust.
- [x] Stable identity, canonical encoding, digest, time, and error contracts.
- [x] Layered architecture, dependency, stable-ID, policy, and release registries.
- [x] Repository-owned policy, dependency, manifest, Rust, agent, and release qualification entrypoints.
- [x] Keep layered integrity manifests synchronized with every tracked source revision.
- [x] Close all source/registry/schema drift beads with retained before-and-after evidence.

## Phase 1 — Evidence, custody, and canonical authority

- [x] Immutable sensor capsules and uncertain capture intervals.
- [x] Coverage witnesses and explicit negative-evidence semantics.
- [x] Content-addressed in-memory object graph and child-first/root-last publication.
- [x] Ordered reference `EvidenceDeltaBatch` authority ledger.
- [x] Durable journal recovery and incomplete-tail policy.
- [x] Deterministic virtual source, delivery mutation, replay bundle, and mock-model path.
- [x] Local storage, MVCC projections, rebuild, backup and restore of a fresh V2 quickstart, retention and deletion reference paths.
- [ ] Recover a stopped V2 site after a daemon run, preserving control and notification history and their pins with dispatch fenced (RC-73/T66).
- [x] ATP, RaptorQ, eviction checks and local parity repair components.
- [ ] Prove a real archive fallback and cold recovery for the same incident after a lost acknowledgement. Follow every held or inaccessible derivative to a blocker or deletion receipt.

## Phase 2 — Event and external-effect reference path

- [x] Evidence-linked event hypotheses and conservative unknown-presence policy.
- [x] Independent-failure-domain requirement before alert preparation.
- [x] Prepare/commit/watch/reconcile/terminal publication grammar.
- [x] Idempotency, obligations, local operation receipts, and indeterminate outcomes.
- [x] Guarded situation projection that requires exact `Prepared` state before exposing commit.
- [x] Verified-delivery, lost-acknowledgement, and proved-failure reference scenarios.
- [x] Notification boundary, webhook and relay implementations, idempotent escalation and retained delivery reference scenarios.
- [x] Cancellation, disconnect, crash, timeout and compensation fixtures.
- [ ] Recover the same effect, archive obligation and remaining allowance in a second installed process after interruption.

## Phase 3 — Agent cognitive operating membrane

- [x] Contract basis and orthogonal epistemic/provenance/hypothesis state.
- [x] Possible-world envelope with protected adversarial residuals.
- [x] Capability-valid affordance frontier and categorized control envelope.
- [x] Situation frame, situation capsule, deterministic publication, and root-closed handoff.
- [x] Resource state, action costs and an escrow ledger model.
- [ ] Prove durable multidimensional accounting when CLI and MCP race for the last allowance or lose a paid reply.
- [x] Semantic context pack and critical-preserving compression receipt.
- [x] Meaningful-delta classification with protected non-coalescible transitions.
- [x] Silence certificates and exact continuation streams.
- [x] Immutable semantic handles and deterministic H0–H4 hydration reference behavior (including privacy-masked H2/H3 visual hydration).
- [x] Bind every expansion reference in every registered view to an exact semantic-handle descriptor.
- [x] Durable mission, objective, session, symbol-table, workspace, and handoff-resume stores (segmented & checkpointed at scale).
- [x] Attention frontier, investigations, hypotheses, information-value acquisition, contingent plans, execution episodes, and learning proposals.
- [x] Multi-agent work claims, leases, transfer, duplicate prevention, and orphan recovery.
- [x] Local CLI and stdio MCP operation catalog, dashboard and bounded transcript comparisons.
- [ ] Demonstrate equivalent decisions, refusal and recovery across all advertised surfaces, including high-gap compact views and an explicitly enabled remote service.

## Phase 4 — Native sensing, media, models, and graph intelligence

- [ ] Qualified camera discovery, transport, authentication, continuity, and health adapters (loopback `QL-ADAPTER-001` & Wyze/UniFi/ONVIF implementations complete; full multi-vendor physical hardware-tuple field qualification remains open).
- [x] Pure-Rust reference media paths including H.265 Main and Main10 4:2:0. H.265 RExt and interlaced or non-4:2:0 H.264 remain unsupported.
- [ ] Prove real Linux V4L2 negotiation and selectable UVC and Tuya supervision, including unplug, generation change and recovery.
- [x] Pure-Rust package verification and execution for YOLOX-Nano and SqueezeNet 1.1.
- [ ] Trace one detector proposal through a second verifier to a retained decision and evaluate the cascade on a sealed, authorized cohort.
- [x] Reference graph algorithms and search kernels with finite differential tests.
- [ ] Feed the incremental search index from live committed deltas, test retraction on restart and measure the installed join and planner against independent baselines.
- [ ] Owner-authorized drone capture, explicit flight control boundary, geofence, battery, and evidence custody.
- [ ] Existing Blender twin import into native immutable visual/geometric/behavioral representations.
- [ ] Evidence-linked localization atlas and robust 2D-to-3D camera registration.
- [ ] Terrain-aware world tracks retaining class, posture, support, and shared uncertainty.
- [ ] Next-camera, occlusion-emergence/frame-region, and capture/availability-time forecasts.
- [ ] Human/animal/unknown trajectory priors with protected off-path alternatives.
- [ ] Live twin/calibration/clock/coverage invalidation and native inspection views.
- [x] Interoperability laboratory campaigns against retained foreign oracles without admitting foreign runtimes into production (`QL-LAB-001`).

## Phase 5 — Security, privacy, retention, and operations

- [x] Capability projection, owner masks, privacy transforms and canary tests on selected reads and effects.
- [ ] Prove revocation across every derived view, read and effect, including disconnected subscribers and resumed workspaces.
- [x] Key management, secret isolation (`fss-vault` OS Keychain / Secret Service + zeroize), client-side XChaCha20-Poly1305 AEAD envelope encryption, audit export, tamper evidence, and recovery drills.
- [x] Retention schedules, holds, derivative lineage and deletion proof components.
- [ ] Verify deletion or explicit blockers across observer history, search, archives and exports after a cold restart.
- [x] One-version-universe upgrade, rollback, stale-generation, and mixed-binary refusal campaigns (incremental v1→v2 migration with `SIGKILL` recovery).
- [x] Bounded service topology, cancellation drains, pressure degradation, observability, and resource accounting under Asupersync (`fss-daemon` + `asupersync_concurrency_guard.py` 0 tokio / 0 unbounded / 0 detached).

## Phase 6 — Qualification and release

- [ ] Complete and retain passing `scripts/qualify.sh` receipts on `HEAD` across policy, rust, reference, custody, security, privacy, media, archive, model, geometry, threat, agent, scale, and adapter lanes (currently `0` retained `qualified` claims on `HEAD`).
- [ ] Meet full multi-target `QL-AGENT` / `GATE-115` and live physical-camera field thresholds across `linux-x86_64`, `darwin-arm64`, and `windows-x86_64`.
- [ ] Pass GATE-115 across the complete sealed multi-platform corpus.
- [ ] Pass native adapter, media, model, graph, storage, security, privacy, platform, upgrade, rollback, and canary gates on all three target triples (`QL-LINUX-001`, `QL-MACOS-001`, `QL-WINDOWS-001`).
- [ ] Assemble signed artifacts with complete dependency, source, toolchain, platform, and custody receipts across the full target matrix.
- [ ] Publish the complete locally qualified GATE-120 release root child-first and root-last.

## Near-term critical path

1. Pin the source, build, actual command and consumed evidence. Prove each installed capability independently and restore the complete Rust lane (RC-89/98/104/105).
2. Use the three-recording review to exercise compact byte limits, stable IDs, hydration and a second operator's remaining budget (RC-61/80/90).
3. Join observation, decision, effect, archive, handoff and recovery on one incident, then remove one premise at a time (RC-54/55/69/70).
4. Check that denied or expired access stays denied after restart and through deletion (RC-66/86/88).
5. Measure field quality and cost with named denominators. Advance GATE-115 and GATE-120 only after independent readers verify the required lanes and release inputs (RC-58/63/71).

### Parallel twin-to-handoff critical path

Prioritize these vertical capabilities alongside the existing agent/custody work,
using reference fixtures until live media and runtime prerequisites qualify:

1. freeze the neutral export contract and import an actual evaluated scene;
2. prove coordinate conversions, support queries, and robust supplied-correspondence PnP;
3. automate matching with the source-image/landmark atlas and bounded alternatives;
4. retain 2D observations while estimating terrain-aware world tracks;
5. demonstrate next-camera, frame-region, and time predictions on two-camera recordings;
6. add class-conditioned route priors without deleting protected off-path hypotheses;
7. qualify live invalidation, privacy, cancellation, resource pressure, and Blender-absent operation.

Existing-twin installation does not require another reconstruction or simultaneous
drone flight when unchanged static landmarks suffice. The manual shuttle remains
available for missing geometry, scale, or time evidence. Reconcile affected bead
dependencies explicitly before implementation; imported data does not bypass
calibration, custody, or GATE-070/080/115 evidence. All new runtime items above are
unchecked because adopting a plan is not implementing or qualifying its features.
