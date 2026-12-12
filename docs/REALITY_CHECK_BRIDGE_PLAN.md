# Reality check and bridge plan for Franken Surveillance System

## Decision on 2026-12-12

**Keep FSS at unqualified reference status.** A user cloning `bfe9e2ee6` cannot build the advertised CLI and daemon together. With unpublished fixes, a user can initialize a site, observe a disconnected source, resume an agent session and run a trained model against retained input. The evidence still stops short of one unattended property where the operator can trust the alerts, silence, recovery and cost.

The most useful next demonstration is **one site, one evidence history, two runs**. Show what happens with an independently labeled event and with the same camera disconnected. Carry the same evidence identities from ingest through a read-only agent explanation, a permitted test notification, restart and reconciliation. Do this before making further throughput or breadth claims. Keep the independent quality, privacy, native release and exact-device gates.

The [engineering handoff](SESSION_HANDOFF_2026-12-12_REALITY_CHECK.json) records the revision, test manifests, failure names, checksums, scope and replay instructions. This review supersedes the December 10 measurements below. Their design proposals and stable task IDs remain available for comparison. New rows are work requests only. No qualification, device permission, model activation or notification authority follows from this review.

### Evidence boundaries

| Surface | Evidence | What it permits us to say |
|---|---|---|
| Published source, `bfe9e2ee6a98955aa72098f79019d0b6f60b2cb9` | Git archive, pinned nightly 2026-12-07, locked offline build of seven binaries and workspace library tests both exit 101. `crates/fss-reference/src/onvif/http.rs:933` uses an unbound `tls_trust`. | A clean build is blocked before tests. The remote heads agreed at sampling. Release listing returned no GitHub releases. Archive tags and files on one host give no evidence about installed versions. |
| One correction | An export with only the checkout's ONVIF line corrected reaches unbound `protocol` at `crates/fss-daemon/src/observer_supervisor.rs:2275,2345,2412`. | The first error masks three further errors. Validate trust and protocol dispatch in the correct arms before publishing the fix. |
| Unchanged source subset | Excluding CLI, daemon and reference, 24 library targets pass 1,260 tests. Seven additional core and graph targets pass 43 tests including incremental vs rebuild, compression and accretion. | Strong deterministic foundations. This excludes the three packages on the user path. |
| Checkout experiment | Archive plus 45 pre-existing source, manifest and E2E file changes, digest recorded in the handoff. All seven binaries build. Library tests give 5,461 passes, 36 failures, two ignored. | Diagnostic only. These files belong to ongoing work. Neither the binaries nor the closures visible only in the shared tracker are part of the audited commit. |
| Official runner | 17 attempts on this host stop at `capacity-preflight` with a refused 10 GiB request and unavailable byte count. OS seal degraded. The clean archive independently fails manifest audit on 56 base digests, four delta digests and one missing entry for this plan. | Zero successful lane receipts from this review. The host refused admission. The failures are independent of the compiler errors. No gate or storage threshold was relaxed. |
| Claims and delivery | The policy check with `--skip-manifest`, stable IDs, dependency audit and constitution, semantic planes, Asupersync guard and claim checker pass separately. The latter counts 29 claims across four surfaces, zero promoted and zero receipts inspected. `fss capabilities --json` returns `reference_implementation_unqualified` and `qualified=[]`. | The old 49-qualified claim count is obsolete here. `verify_website_showcase.py` with the experimental executable still lacks scale benchmark, daemon soak and Asupersync lab receipts. |

### What a user can actually do in the experiment

1. `quickstart` with a loopback RTSP address on closed port 1 and `--no-model` initialized LAYOUT and a v2 site manifest. Doctor called local storage healthy. Two daemon ticks recorded one gap, zero corroborated events, three verified batches, zero active tasks and zero leaked obligations at shutdown. Status after exit correctly returned `ERR-DAEMON-OFFLINE-001`. The events query before and after stayed `unknown` and warned against certified physical absence. This is a successful disconnected-source test. It cannot demonstrate streaming or alert delivery.
2. Session open, orient, pulse, handoff and resume returned typed envelopes. Resume preserved the session ID. Default orient was 45,868 bytes and pulse 32,613 for this site. The MCP stdio handshake listed 14 tools and 14 resources. With JSON-RPC id 2, tool listing shrank from 146,452 bytes inline to 11,593 compact, excluding newline. That improvement leaves the decision payload, hydration cost and task accuracy to measure separately. Three handoff campaign tests fail at the same overconstrained Pulse trial in `slo_agent_handoff_001.rs:3606`.
3. On a separate root, `fss-file import` retained a 64×48 color-bars JPEG. `fss-infer package-detect` used the pinned YOLOX-Nano package and returned 18 candidates and three “tie” detections. This is a useful negative control for interpreting raw model output. No event or false-alert rate can be inferred from that frame. `fss-evaluate` on the smoke TSVs reported caller-declared coverage and activated no threshold.
4. The 32 selected integration targets had 238 passes and eight failures. The CLI contributed 101 passes and four failures, reference 73 and three, and daemon 64 and one. The 500-seed v1/v2 migration comparison and six-stage cascade passed. The 540-tick replay failed its independent-cluster assertion at `real_camera_replay_and_soak_e2e.rs:313`. The passing direct factory and masking tests cannot show an actual supervisor sends a frame. A CLI AVI cold decode also rejected the recorded JPEG interpretation. Retain both the refusal and the fixture until the correct contract has been identified.

### Coverage of the whole vision

The review used the full agent instructions, README and comprehensive plan. A document census indexed 748 Markdown files and 176,095 lines. Detailed secondary review focused on registries, errata, decisions, live gaps, the agent, media, archive, release, twin, footage and observer plans and relevant implementation paths. This is a targeted runtime and contract review. No claim is made that every line of secondary documentation, every target or a physical installation has been verified. The archive contains 27 workspace libraries, 49 binaries, 42 examples and 1,228 integration test targets. A search for explicit Rust unfinished markers found no `todo!` or `unimplemented!` match. The important failures occur at compile time and at real boundaries between components.

The mapping follows `architecture/stable_id_resolution.json`. Each numbered GOAL has an existing owner `fss-x4a.1.19.N`, and the 15 scenarios have owners under `fss-x4a.5.58`. Each row assesses a capability. Ticket counts do not measure acceptance. “Partial” identifies working code with an unproved boundary. “Blocked” identifies an observed failure or unmet prerequisite. “Unproved” identifies missing representative evidence. Paths below are relative to `crates/` unless otherwise stated.

| GOAL | State and strongest evidence | Work required for an operator to rely on it |
|---|---|---|
| 001 Interoperability | Partial. `fss-daemon/src/sensor_network.rs:814–840` dispatches RTSP AVC/HEVC and HTTP MJPEG. TUTK and UniFi return driver errors there. Secure URL refusals remain around 996 and 1530. | RC-08, T07, GATE-020/030/090/100. Prove each authorized tuple through daemon reconnect, firmware drift and revocation. Protocol libraries, enrollment and replay have distinct readiness. |
| 002 Source and time | Partial. Retained JPEG identity and `file_ingest_fault_contract` exercise source custody. AVI cold decode fails in `file_cli_contract`. | GATE-040, RC-23/T16. Reopen retained source across restart, preserve clock intervals, drops, opt-in audio and explicit unsupported profiles. |
| 003 Low latency | Unproved. `supervisor.rs` polls live inputs. The isolated two-tick run measures drain only. | RC-07/T05, RC-20/T09a. Publish end-to-end age, tails, drops, CPU and memory at registered load with slow storage and a slow observer. |
| 004 Calibrated mesh | Partial. `calibration_invalidation_coverage_contract` and graph timeline tests exist. Active topology is declared-zone incidence. | GATE-070, BTI-001…009. Check held-out geometry, occlusion, residuals and invalidation against independent observations. |
| 005 Rare events | Unproved. One trained package executes. The 540-tick replay assertion fails. | RC-09/T14, `fss-yslqz`, GATE-080. Use sealed, consented property splits, benign hard negatives and calibrated abstention at the registered rates. |
| 006 Observability | Partial. A real gap remained unknown. `supervisor.rs:361–388` ignores topology reconciliation errors. | NS-3, RC-17/T11, RC-27. Remove stale coverage from all negative reads until a current witness exists. |
| 007 Event explanation | Blocked. H2 reopening, shared-domain holds and H3 transport failures in `fss-cli` coexist with working metadata queries. | GATE-060 and INV-086. Recover exact producer, dependency closure, redaction and the reason an alternative was held, across CLI and MCP. |
| 008 Crash and retry | Blocked. Six `alert_recovery_tests::backup_restore` errors and eight daemon notification authority errors. | NS-6/14, GATE-040/060. Reconcile restores, ambiguous sends and retries with the original digest and work fence. |
| 009 Privacy | Partial. Masking tests run. ONVIF private-file test rejects the supplied path. The observer output path lacks a live receipt. | RC-12, SSO-12/20, NS-8. Prove zero leakage, expiry, child closure and erasure under revocation. Owner-only decisions stay pending. |
| 010 Economy | Unproved. Registry has 41 operations requiring models. Counts and synthetic timings cannot establish appliance cost. | Scale lane, RC-20/T09a, VIT-013. Measure byte-days, cold verification, energy, uplink, queue loss and operator interventions with matched truth. |
| 011 Agent efficiency | Partial. MCP discovery improved 12.6× by bytes. Pulse is still 32.6 kB here. | RC-10/T15, TEST-AGENT-COMPRESSION-001. Compare total cost through correct resolution, including follow-up reads and human review. |
| 012 Deterministic diagnosis | Partial. Incremental equivalence fuzz tests pass. The integration sample includes seeded chaos. | GATE-010, RC-07/T05. Retain failing seeds and replay through actual regions, including cancellation and lost acknowledgments. |
| 013 Compatibility | Partial. Policy checker reports zero promotions. Manifest and showcase fail independently. | RC-03/T01 and RC-18. Derive claims from digest-matched outcomes and test wrong generation, expiry, missing lanes and replay. |
| 014 Degradation | Blocked. Disconnection is visible, but two recorded optical tests miss expected cancellation. | GATE-030/040. Bound work across gaps and ensure cancellation prevents partial publication even on a cheap early return. |
| 015 Deployment learning | Unproved. Evaluation is derived only. No field improvement established. | NS-13, SSO-18. Compare a frozen baseline on separate properties, require human approval and preserve the original replay. |
| 016 Extensibility | Partial. The one closed GOAL has dependency and plane guards. A clean build still fails. | GATE-000, RC-24. Exercise an admitted extension and reject forbidden dependencies, effects and unknown configuration at the real boundary. |
| 017 Release | Blocked. No successful qualification here. `scripts/qualify.sh` release path directly invokes policy, rust, media and archive. | GATE-120. Verify the complete applicable matrix and exact sibling closure on controlled native DSR hosts. Test refusal of partial, stale and mixed-host bundles. |
| 018 Research | Partial. Rebuild comparisons and TSV replay are reproducible locally. | WP-140, RC-09/T14. Retain consent-compatible inputs, split and censoring rules, uncertainty, failed trials and resource curves. |
| 019 Legibility | Partial. AgentResponseEnvelope, SituationCapsule and typed diagnostic observed. `fss config explain site --json` exits 2 as unknown. | GATE-110, DOC-013, RC-28. Explain effective values without exposing secrets. Separate inspection from witnessed repair. |
| 020 Cognitive economy | Blocked. Compression tests pass but the constrained handoff campaign fails. | NS-9/10, GATE-115. Price omitted evidence, preserve warnings and return a typed refusal or continuation within budget. |
| 021 Decision discipline | Blocked. Six `plan_obligation_graph` tests stop at EvidenceRequired. | NS-7/15, FSS-249. Prove protected alternatives survive pruning. Select a nondominated, permitted probe or abstain with explicit invalidators. |
| 022 Continuity | Partial. Same-root round trip works. Recovery and constrained rebase remain red. | NS-11/14. Restart on a fresh host after privacy, clock, effect and workspace drift. Verify obligations and authority before reuse. |
| 023 Multi-agent coherence | Unproved in the live appliance. One session surviving restart cannot prove two competing writers are safe. | NS-12. Race two scoped principals, expire one lease, and prove no duplicate action or authority transfer. |
| 024 Epistemic ergonomics | Partial. The bounded empty read is honest. Full evidence hydration fails in the sample. | DOC-034, GATE-115. Compare all eight views and price the cheapest observation that would change the decision. |
| 025 Accretion | Partial. The core accretion qualification contract passes locally. | NS-13. Rebuild from episodes, include negative evidence and reversals, and prove proposals cannot activate policy. |

### Does the existing backlog finish the product?

**No.** In the pre-review live tracker, 1,239 of 1,964 issues were closed, 706 open, 11 in progress and eight explicitly blocked. Viewer found 181 actionable and 544 dependency-blocked. The source archive had 1,937 non-tombstoned rows. The difference includes 27 existing RC children present only in the shared checkout. Of all 250 seed requirements, 187 were closed, 62 open and one in progress. Only GOAL-016, NS-4/5 and GATE-000 were closed in their respective families. Seven closed rows still had outstanding blocking prerequisites, including the WP-050 integration over FSS-049 and WP-090 over reopened FSS-078. Revalidate those claims before using them downstream.

There is **no orphan top-level GOAL**. The holes are smaller, consequential acceptance conditions. The pre-review search found no specific owner for §26.7 configuration explanation. Adjacent factory, graph and onboarding work did not require both directions of observer traffic, transactional invalidation of the live snapshot, or proof of one continuous site history. The newly reproduced regressions need explicit owners beyond umbrella invariant tickets. Finishing every listed task also cannot supply owner decisions, real exposure, or a controlled release host.

- **Observer.** `supervisor.rs:152,443–449` starts and steps a manager, then discards its drain. In `observer_supervisor.rs:5798–5836` a bounded frame API and priority event drain exist. Frame submissions found in that source are below the test boundary at 6738. No production submitter was found in the daemon for frames or adjudication. A factory test driving the manager directly bypasses both edges. SSO-01…11 were closed and SSO-12…20 open. Finish these edges before claiming the streaming plan.
- **Graph.** The December 10 assertion that the daemon never uses the graph crate is stale. `perception.rs:1150–1221` applies active-set changes before fallible snapshot computation. If computation fails, an empty next delta may keep the old snapshot. This is a code-derived risk requiring an injected fault. Neither a stale read nor actual physical coverage was demonstrated. Keep the 36 registered algorithms distinct from the README count and from proofs of live consumers.
- **Site.** `quickstart_cmd.rs:2021–2040` initializes storage ahead of manifest publication. Atomicity per file is insufficient evidence about a crash between vault, layout and site writes. The existing checkout's `rc_16_quickstart_homeowner_e2e.sh` uses no model and no proved media producer. Inventory planning, imported recordings, daemon streaming and site certification need separate receipts.
- **Scope.** The footage plan has 11 closed and 13 open numbered VIT tasks in this snapshot. VIT-D5/D6/D7 are owner decisions. The Blender task crosswalk and NS-5 cover calibration work. A synthetic twin, an oracle clip or a dashboard preview cannot qualify an owner property. Keep live preview, archive repair, off-host retrievability and deletion as independent evidence requirements.

### Work sequence and stopping conditions

1. **Make the committed source reproducible.** RC-24/T17 own the compiler failures. Correcting just ONVIF and the three misplaced checks also exposed the missing MCP `parse` at `server.rs:171`, the `PossibleWorld.protected` fixture at `agent_json.rs:1893`, and an obsolete execution tier and factory arity in the daemon test. RC-03/T01 own manifest and policy consistency, RC-18 the real runner. Repair manifests against reviewed source and retain the failed baseline. The earlier count of Python tools is no evidence about their individual semantics.
2. **Close the two observer edges.** RC-25/T18 own input after masking. RC-26/T19 own disposition and readback. Start with local-only, no inference to authority, cancellation and refusal fixtures. Wire adjudication only through a witnessed request. Require a received result or a visible gap, including when a consumer stalls.
3. **Make stale state unusable.** RC-27/T20 own atomic graph publication. RC-28/T21 own a read-only configuration explanation for commissioning. Both should operate against explicit generations. No implicit upgrades, bare paths to secrets or flattening of unknown states.
4. **Require one site history.** RC-29/T22 link setup through verification with an independent negative control. RC-22 remains the larger appliance campaign. T22 is a short repeatable discriminator at every relevant change. Track primary-source, privacy, observer, notification and rebase failures separately.
5. **Keep independent exits.** NS-1/2 require paired rare and benign events, NS-3/4 loss and drift, NS-5 geometry, NS-6/8 archive and deletion, NS-7/9/10/15 inquiry under limits, NS-11/12/14 continuity and NS-13 learning. Preserve out-of-budget and contradictory trials. Publish a candidate only when `architecture/release_qualification.json`, `architecture/local_qualification.toml`, current registries, clean-host receipts and the public claim surfaces agree. No ETA follows from ticket throughput.

### Failure isolation and ownership

A four-file control used only the four existing corrections in `http.rs`, `observer_supervisor.rs`, `agent_json.rs` and MCP `server.rs`. The same 24 named CLI and daemon failures recurred across the two library suites, `file_cli_contract` and the 540-tick soak. The other 41 pending files are unnecessary to reproduce these observations. This does not identify which change introduced them. In an export with only the ONVIF fix and three observer checks removed, all three handoff campaign failures reproduced while the integrated cascade target passed. The same narrower control reproduced all 14 reference library failures, with 2,930 passing and two ignored. All 36 library failures therefore recur across the smaller controls.

| Additional work | Evidence and competing explanations | Discriminator and exit |
|---|---|---|
| RC-30/T23, notifications and restore | Eight daemon tests encounter an invalid secret ID. `storage/notification_authority/tests.rs:569` supplies two components while `fss-vault/src/secret.rs:214` requires three. Six reference failures report `restore_authority`, mapped in `deployment_backup/transfer.rs:451`. | Correct the positive fixture, keep the invalid input as a refusal, then isolate journal reopen from anchor drift. Prove restored pending work stays fenced and a lost acknowledgment is reconciled without a duplicate. |
| RC-31/T24, evidence access | Six H2 descriptor refusals, five missing JSON flags and two corroboration failures span 13 native tests. The MCP lifecycle stops at AOP-005 with `ERR-AGENT-CONTEXT-INCOMPLETE-001`. | Trace the same durable session from registration to H2/H3 read, including runtime-only refusal. Repair fixtures when stale. Preserve every grant and read witness. |
| RC-32/T25, budgets and proof | MCP rehearsal expects Pulse refusal on a 20,000-token request. Handoff expects refusal at 800 requested tokens. The registry sets a 300-token view maximum. Heartbeat code in `agent_orient/capsule.rs:323` intentionally compresses warnings. | Compare measured mandatory content with the effective cap. Use a genuinely overflowing case and a just-fitting case. |
| RC-33/T26, pressure and shutdown | Four agents against eight simulated cameras end in `ERR-STORAGE-QUOTA-PINNED-001` on graceful shutdown with 12,805,694 bytes pinned against 4,194,304. This may be a correct refusal in a mis-sized positive trial. | Separate a priced normal workload from a deliberate exhausted one. Keep protected roots and expose remaining obligations on restart. Do not change the default limit to make the test pass. |
| RC-34/T27, RC-35/T28 and RC-36/T29, ingestion, replay and private receipt paths | AVI rejects a JPEG interpretation, recorded optical health/watch miss cancellation, and the long soak expects independent corroboration. One ONVIF test fails at umask 002 but passes at 022 and 077 using the same binary. | Reconcile exact codec metadata, cancellation order and the failure-domain witness. Set private modes explicitly on positive fixtures. Keep group-writable and swapped-parent refusal tests independent. |
| RC-37/T30, plan witnesses | Six plan-graph tests stop before their intended assertions at EvidenceRequired. | Provide a valid witnessed fixture and an unstamped twin. Exercise dominators, cycles and mutation rejection separately. |

**Diagnosis rule.** Start at the first failing boundary. Change exactly one factor, retain positive and negative fixtures, and stop at any missing authority. A fail-closed refusal can be correct behavior. Passing by relaxing a grant, skipping a validation, widening a budget, pruning a high-loss world, or replacing a registered oracle would invalidate the result. Re-evaluate downstream failures after the first blocker is removed.

### What would change the decision

**One short acceptance run.** Pin a clean source tree, sibling closure, fixture and oracle digests, initial site, policy, privacy, model and calibration generations. Use an independently annotated loopback stream, a scoped local observer and an explicitly authorized local sink. Hold all else constant across the following arms.

| Arm | Required observation | Invalidating result |
|---|---|---|
| Known eligible event | A retained source or scoped omission, ordered batch, supported and unsafe worlds, plan witnesses, at most one permitted attempt, terminal receipt or honest uncertainty, same anchored explanation after restart | A result produced by an injected event or by a second deployment |
| Same event behind a coverage gap | Gap visible through follow, investigation and handoff, held alert or explicit uncertainty | Certified absence, fabricated corroboration or vanished high-loss world |
| Shared camera, clock or model domain | Shared origin remains visible after replay. Apply only the precise standing rule and its evidence requirements | A duplicate counts as a second independent vote |
| Crash after commit before acknowledgment | An outstanding obligation survives. Observe, verify or reconcile before retry | Automatic resend, false cancellation or “never sent” inferred from silence |
| Revoked lease or new privacy generation | New work denied, buffered output fenced, old handles revalidated or refused, derived copies addressed | Retrieval through a stale view, replica, cached model result or handoff |
| Two principals plus a pinned ring | A single permitted writer, bounded drain, recoverable obligations, explicit pressure and priced next action | Leaked authority, missing protected work or silent drops |

**Statistical exit.** Use the five §24.7 points of 0.01, 0.05, 0.1, 0.5 and 1.0 false alerts per observed property-day. Freeze thresholds before opening the holdout. Under an ideal constant independent Poisson rate and zero observed false alerts, the one-sided 95% upper bound is `−ln(0.05) / D` for D fully observed property-days. Even that simplified bound takes 300 whole days at the first point. Multiple cameras covering one property do not multiply its days. This is an illustration of how little a clean demo tells us. Use the plan's clustered property/session uncertainty, subtype counts, observable exposure, zero cells, ablations and compute tiers for actual decisions. Report unsupported points as such. Keep unknown coverage out of the clean-negative denominator.

**Economic exit.** Compare the same event decisions over camera-days with the observer disabled and explicitly enabled, then repeat with a slow sink. Report p50/p95/p99 source-to-decision age, deadline misses, loss by stage, peak live bytes, retained byte-days, verification reads, energy, egress, human minutes and false escalations. Record unmetered dimensions explicitly. Compute marginal cost per additional correctly resolved episode only if its denominator is positive. Preserve tail failures, zero-benefit arms and the reference oracle before accepting RC-20 optimization.

**Agent exit.** Price the whole job from discovery to a correct decision and handoff. In this Pulse run the compression receipt records 283 tokens and 2,539 bytes, the envelope's consumed bytes field is 252, and stdout is 32,613 bytes. The fields have different scopes. Record context, serialized payload, transport, hydration, retries and rebase separately. Test the 120-token target and 300 maximum on their registered basis. A smaller tool list alone is insufficient. Compare decision fidelity against a full permitted view and preserve warnings when over budget.

**Release exit.** Bind the canonical 16-lane registry to the applicable profile. Reconcile the script's extra diagnostic names and conditional requirements after a real capacity pass. Retain the 100-camera, one-million-commit scale and abrupt-recovery proof, exact Linux x86_64, macOS arm64 and Windows x86_64 native receipts, and refusal of incomplete publication. No mixed revision, synthetic quality score, green hosted workflow or pre-existing local binary can substitute for those artifacts.

### Execution map

Each suffix is relative to `fss-rc-bridge-epic-tzu2o`. Start with **`fss-rc-bridge-epic-tzu2o.28`**. A companion owns independent replay, failure injection and evidence. The paired implementation starts with a failing test. The listed gate is a consumer of that proof, sometimes through a dependent task. None of these tickets grants approval to operate a site.

| Work | Companion | Required result | Gate |
|---|---|---|---|
| RC-24 (`.28`) | RC-T17 (`.29`) | Restore the committed CLI, daemon and test builds under the locked nightly | 010 |
| RC-25 (`.30`) | RC-T18 (`.31`) | Route eligible masked frames from real supervisor ticks to a scoped observer | 115 |
| RC-26 (`.32`) | RC-T19 (`.33`) | Preserve drained observer results and uncertainty through anchored readback | 115 |
| RC-27 (`.34`) | RC-T20 (`.35`) | Publish active topology and its input delta atomically and invalidate failed reads | 115 |
| RC-28 (`.36`) | RC-T21 (`.37`) | Explain the winning configuration source without disclosing private values | 110 |
| RC-29 (`.38`) | RC-T22 (`.39`) | Make one-site commissioning recoverable across layout, vault and manifest cuts | 060 |
| RC-30 (`.40`) | RC-T23 (`.41`) | Restore the positive authority fixtures and verify the backup dispatch fence | 060 |
| RC-31 (`.42`) | RC-T24 (`.43`) | Resolve native H2 and H3 evidence reads against the right durable session | 110 |
| RC-32 (`.44`) | RC-T25 (`.45`) | Reconcile Pulse admission, compression accounting and handoff trial expectations | 115 |
| RC-33 (`.46`) | RC-T26 (`.47`) | Separate recoverable storage pressure from healthy multi-agent shutdown | 115 |
| RC-34 (`.48`) | RC-T27 (`.49`) | Recover explicit AVI decode semantics and cancellation across optical gaps | 040 |
| RC-35 (`.50`) | RC-T28 (`.51`) | Explain the missing independent corroboration in the 540-tick replay | 060 |
| RC-36 (`.52`) | RC-T29 (`.53`) | Make the ONVIF parent-replacement witness independent of process umask | 030 |
| RC-37 (`.54`) | RC-T30 (`.55`) | Restore plan evidence preconditions before testing obligation graph semantics | 115 |

Two revisions expanded the plan to separate failure causes and then define paired, statistical and cost controls. Five checks covered scope, fault criteria, dependencies between tests, gate consumers and final graph consistency. The last check found no missing pair, consumer, status change or active cycle among the new work. After the additions the shared tracker had 1,992 non-tombstoned issues. Viewer reported 182 actionable and 571 blocked by readiness, including the eight explicitly blocked. Both triage and plan identified RC-24 as the first move, unlocking 13 direct successors. The pre-existing shared changes are excluded from the publication of this review. Recompute graph counts after synchronization.

---

<details>
<summary>December 10 audit at af6861a23, retained as a historical snapshot</summary>

## Reality Check Bridge Plan — Franken Surveillance System (`fss`)

> **Historical status:** Reality Check Bridge Plan (**Ambition Round 3 — Final Pre-Bead Revision**, `2026-12-10`, base commit `af6861a23`, toolchain `nightly-2026-12-07`, `asupersync = "=0.7.0"`).
> **Purpose:** Close every single conceivable gap between the constitutional vision in `README.md`, `AGENTS.md`, `COMPREHENSIVE_PLAN_FOR_FRANKEN_SURVEILLANCE_SYSTEM.md`, and `docs/STREAMING_SEMANTIC_OBSERVER_PLAN.md` versus verified ground-truth code at `af6861a23` — with zero shortcuts, zero process theater, `alien-graveyard` / `extreme-software-optimization` breakthroughs (all `EV >= 2.0`, `#![forbid(unsafe_code)]`, explicit isomorphism proofs & fallback triggers), structural zero-leak frame views, zero external binary shell-outs, and failure-first verification across all 18 readiness dimensions (`R1`–`R18`).
> **Rule:** Revised **in-place** through Ambition Rounds 1, 2, and 3, then fully materialized into self-contained `.beads/` tasks via `br` CLI and refined through 4–5 Plan-Space Refinement passes until convergence. This document grants no qualification claim; claims derive strictly from retained passing proof roots.

---

## 1. Ground-Truth Baseline (`2026-12-10`, `HEAD` = `af6861a23`)

- **Codebase:** 27 workspace crates, 4,497 `.rs` files, 2,785,269 LOC (~1.60M prod + ~1.18M test/example), 49 Cargo binaries (48 in `fss-cli` + 1 `fss-daemon`; 8 dev binaries = 2.46 GiB, all 49 ≈ 13–15 GiB), 13 excluded crates (`standalone/fss-graph-integer` + 12 `experiments/*`).
- **Beads:** 1,937 total — 1,222 closed (63.1%), 692 open, 15 `in_progress`, 8 `blocked` (715 not closed; 0 DAG cycles; 680 stale >14d; `fss-x4a.5.21` artificially blocks 117 downstream issues; 310+ P0 open beads [43%] are registry/invariant/admission reconciliation paperwork; 65+ are stalled exploit/liberation beads).
- **Live Verification Measured Today (`2026-12-10`):**
  - Rust unit tests: **1,522 / 1,522 PASS** across 19 crates tested live (`fss-daemon --lib`: **460/460**, up from 391/33 on Dec 7).
  - Compiler cleanliness: **26 warnings** (`8` `fss-daemon`, `18` `fss-reference`) breaking `clippy -- -D warnings`.
  - Policy checkers: **15 / 16 PASS** directly; **`manifest_audit.py` FAILS** on 4,190 gitignored local files; `scripts/qualify.sh` fails at `capacity-preflight` (`sbh` red on `/data/projects`).
  - Live CLI / MCP execution defects caught today:
    - `fss capabilities --json` outputs `"status":"reference_implementation_unqualified"` while listing **49 items** under `"qualified"`!
    - `fss quickstart --root <dir>` writes `site.json` without `LAYOUT`, so `fss doctor --root` immediately returns `"verdict":"not_a_deployment"` and `fss session open` fails with `ERR-DOCTOR-NOT-A-DEPLOYMENT-001`!
    - `fss-mcp` `tools/list` blasts **146,453 bytes (~36,600 tokens)** into the LLM context window before tool call #1!
    - `fss vault doctor` (`crates/fss-cli/src/vault_cmd.rs:725-731`) prints `"macos_keychain"` / `"linux_secret_service"` via compile-time `cfg!` while `MacOsKeychainBackend` & `LinuxKeyringBackend` have **0 callers** outside `fss-vault`!
  - Retained receipts & registries: **0 / 40 passing** receipts (`40 / 40` `status: "failed"`), **0 / 16** lanes qualified, **0 / 28** SLOs achieved (despite **62,789 LOC** of `*slo_*.rs` compiled into prod `src/`), **0 / 29** claims promoted, **1 / 15** `GATE-*` closed (`GATE-000` only), **1 / 13** FrankenSuite siblings Cargo-linked (`asupersync`), **0 / 44** Python qualification scripts (34,344 LOC) run Cargo, **0** real labelled surveillance clips.
  - Ambient authority & panic-surface leaks in prod `src/`: **681 `std::fs`**, **410 `std::time`**, **215 `std::net`**, **249 `std::sync::{Mutex,RwLock}`**, **30 `std::env`**, **18 `std::thread::sleep`**, **19 mutable/lazy `static`s** (17 `AtomicU64` + 2 `OnceLock`/`LazyLock`), **38 `unreachable!()`** bypassing `clippy::panic = "deny"`, and **2 hardcoded placeholder digests** in CLI prod (`observer_cmd.rs:2018`, `event_hydration_query_cmd.rs:527-557`).

---

## 2. Anti-Ceremony Freeze & Architectural First Principles

Until Tracks 1–3 ship verified green with real compiled Rust execution and retained passing receipts:
1. Create **zero** new `*slo_*.rs` simulator files in production `src/`.
2. Create **zero** new zero-Cargo Python proof-bundle synthesizers; every qualification gate MUST execute compiled Rust binaries/tests or verified Lean 4 / TLC toolchains and record exact command digests.
3. Create **zero** new Cargo `[[bin]]` targets (net binary count MUST strictly decrease from 49 → 3).
4. Create **zero** new `SCHEMA-*` paperwork beads outside an active vertical contract.
5. **Failure-first discipline (`AGENTS.md` Step 8):** Every track ships explicit negative/adversarial/fault tests *first* covering cancellation (`request → drain → finalize`), packet gaps, clock skew, corrupt inputs, stale firmware/generations, model crashes, partial archive publication, duplicate requests, stale workspaces, handoff drift, missing coverage, and ambiguous (`Indeterminate`) effects.

---

## 3. Comprehensive Gap-to-Target Resolution Plan (Ambition Rounds 1–3)

### Track 1 (P0) — Qualification Truth, Zero-Warning Build, Onboarding Fix & Security Hygiene

#### 1.1 `RC-03` + `RC-18` — Green Local Qualification, Zero-Cargo Theater Retirement, `fss-qualify` Rust Runner & 6-Surface Honesty Sync
- **Current state:** `qualify.sh` fails on `capacity-preflight` and `manifest_audit.py` (4,190 gitignored files); 26 compiler warnings break `-D warnings`; `qualify.sh release`/`full` skip 7 release-required lanes and bypass `commands.jsonl` for `media.sh`/`archive.sh`; 6 lane scripts omit `--locked` and 2 hardcode `/tmp/fss-mac-target`; 44 Python scripts (34,344 LOC) synthesize fake JSON proof bundles with **0 Cargo calls**; all 4 native lanes (`scripts/ql_native_lane.py:599-601`) explicitly exclude compiling/testing Rust; 6 status surfaces violently contradict each other; `proofs/lean4/Formal001..010` (0 `sorry`) and `proofs/tla/` lack retained machine verification receipts.
- **Target state:**
  1. `scripts/manifest_audit.py` cleanly excludes gitignored transient local artifacts (`.pytest_cache`, `storage.sqlite3*`, `website/art/estate/build`, `website/.next-*`, `website/.ruff_cache`), stray `rr` (0 B) and 6 zero-byte `mtd*.bin` files are removed, and `python3 scripts/manifest_audit.py` exits 0.
  2. All 26 compiler warnings in `fss-daemon` (8) and `fss-reference` (18) are fixed; `cargo clippy --locked --offline --workspace --all-targets -- -D warnings` exits 0; `nix` version duplication in `Cargo.lock` (`0.31.4` vs `0.32.0`) is resolved and all 13 stale entries + `thiserror`/`sha2` contradictions in `architecture/dependency_allowlist.toml` are repaired.
  3. All 38 production `unreachable!()` sites and 2 CLI placeholder digests (`crates/fss-cli/src/observer_cmd.rs:2018`, `crates/fss-cli/src/event_hydration_query_cmd.rs:527-557`) are replaced with typed non-panicking `Result` errors / real verified fields.
  4. `scripts/qualify.sh` runs `media.sh`/`archive.sh` via `run()` (logged in `commands.jsonl`), enforces `--locked` in every `scripts/lanes/*.sh` with zero hardcoded `/tmp/fss-mac-target` paths, wires `release` to execute all `required_for = ["release"]` lanes, and replaces `ql_native_lane.py`'s Python simulation with real native `cargo build --release --locked --offline` + live binary smoke + SBOM/checksum/signature verification.
  5. Retire the 44 zero-Cargo Python proof synthesizers by introducing a real Rust qualification binary/subcommand (`fss qualify` / `crates/fss-qual-sim`) that executes real compiled Rust suites + Lean 4 (`lake build`) + TLC verification and writes verifiable content-addressed `qualification-receipt.json` bundles (no hardcoded Python dicts ever again!).
  6. Harmonize ALL 6 status surfaces mechanically from retained passing receipts: `fss capabilities --json` (`crates/fss-cli/src/fss_cmd.rs:664` moves all 49 unverified `"qualified"` strings to `"implemented"` / `"reference_verified"` until a real passing receipt for `HEAD` promotes them), `website/public/capabilities.json` (regenerated from `fss capabilities --json`, removing nonexistent `target/test-logs/` pointers), `README.md` §"Current status", `ROADMAP.md`, `IMPLEMENTATION_STATUS.md` (split into concise generated current table + historical archive), and `architecture/*.json`.
- **Verification:** `bash scripts/qualify.sh --lane policy`, `bash scripts/qualify.sh --lane rust`, `cargo clippy --locked --offline --workspace --all-targets -- -D warnings`, `python3 scripts/claim_proof_bundle_checker.py`, `python3 scripts/verify_website_showcase.py` all exit 0 with retained passing receipt on `HEAD`.

#### 1.2 `RC-16` — Cold-Host 1-Camera Homeowner E2E (`fss quickstart` `LAYOUT` Init + Pairwise-Disjoint Alert Fix)
- **Current state:** `fss quickstart` (`crates/fss-cli/src/quickstart_cmd.rs`) creates `site.json` without initializing `<root>/LAYOUT` (deployment layout descriptor), so `fss doctor --root <dir>` immediately returns `"verdict":"not_a_deployment"` and `fss session open --root <dir>` fails with `ERR-DOCTOR-NOT-A-DEPLOYMENT-001`. Separately, `crates/fss-daemon/src/standing_alerts.rs:205-216` (`has_two_independent_supporting_domains`) checks a single scalar string `ev.failure_domain`, allowing two cameras sharing a common model/observer/power failure domain to falsely claim `"corroboration":"multi_sensor"`.
- **Target state:**
  1. `fss quickstart` atomically initializes a valid v2 deployment root (including `LAYOUT`, empty anchored ledger/pack store metadata, and `site.json`) using root-last publication so `fss doctor --root <dir>` returns `"healthy"` (or explicit `"attention_required"` for unstarted daemon) and `fss session open` / `session orient` succeed immediately without manual pre-steps.
  2. `standing_alerts.rs:205-216` delegates to `fss-fusion`'s transitive common-cause failure-domain hull clustering (requiring >= 2 pairwise-disjoint failure-domain sets across sensor, power, network, and model/observer families before labeling `"corroboration":"multi_sensor"`).
  3. Full cold-host loopback E2E test script (`scripts/e2e/rc_16_quickstart_homeowner_e2e.sh`) exercises: `fss quickstart` → `fss doctor` → start `fss-daemon` against loopback RTSP server → detect target → verify `[UNCORROBORATED · 1 camera]` TLS 1.3 webhook receipt → `fss session open` → `fss session orient` → clean `request → drain → finalize` shutdown, emitting structured JSONL step logs.

#### 1.3 `RC-15` — Honest `fss-vault` OS Keychain / Pure-Rust D-Bus Secret-Service Wiring
- **Current state:** `crates/fss-vault/src/{os_backend,os_transport,manager}.rs` implements `MacOsKeychainBackend`, `LinuxKeyringBackend`, and `VaultManager`, but has **0 callers outside `fss-vault`**. `crates/fss-cli/src/vault_cmd.rs` only uses `LocalEncryptedVault`, `vault_cmd.rs:725-731` prints `"macos_keychain"` or `"linux_secret_service"` via compile-time `if cfg!(target_os = ...)` without ever probing an OS keyring, and `os_transport.rs:157` shells out to external `secret-tool` / `/usr/bin/security` via `std::process::Command` (in tension with `foreign_executables_allowed_in_production = false`).
- **Target state:**
  1. **Linux Pure-Rust D-Bus Secret Service (Zero External Shell-Out):** Reuse `fss-packet`'s existing pure-Rust D-Bus wire framing over `DBUS_SESSION_BUS_ADDRESS` Unix domain socket (`org.freedesktop.secrets` `OpenSession`/`CreateItem`/`GetSecret`) so Linux secret storage has **zero `secret-tool` process spawn** and **zero `unsafe`**! On macOS, explicitly gate `/usr/bin/security -i` behind a DEP-recorded OS-service boundary (since Apple Security.framework is C-ABI only under `#![forbid(unsafe_code)]`) with strict `env_clear()`, stdin-only secret transfer, zero argv leaks, and zeroized buffers.
  2. Wire `VaultManager` into `fss-cli` (`vault_cmd.rs`, `quickstart_cmd.rs`, `observer_cmd.rs`) and `fss-daemon` with explicit `--backend auto|os-keychain|local-encrypted` selection and zero silent cross-backend fallback.
  3. Replace `vault_cmd.rs:725-731` with a real bounded liveness/capability probe reporting exact `os_backend_probe_status` (`available` | `unavailable_headless` | `not_configured` | `refused`) plus `active_backend`.

#### 1.4 `RC-12` — Owner-Gated Security Hygiene & Constitutional Compliance Triage
- **Current state:** 407 git-tracked files in `deliverables/` (7 private keys incl. 2 RSA IoT `privkey.pem`s, `com.jeffreyemanuel.persistent-exploit.plist`, MIPS shellcode `wyze-shsrv.{S,mips.el}`, ~30 MiB firmware blobs), `docs/exploit/*`, `evidence/excerpts/H-005b/exploit.py`, `docs/NEGATIVE_EVIDENCE.md:119-160` (active CVE/ROP/heap-spray notes), and 65+ exploit/rooting beads clash directly with `AGENTS.md` §Security boundary & `NONGOAL-002`.
- **Target state (owner-gated — zero autonomous destructive deletion):** Produce a complete machine-readable inventory manifest of every sensitive/exploit path and bead for owner sign-off, relocate/purge owner-confirmed private keys & exploit artifacts out of public git with `.gitignore` + pre-commit/policy guards, rotate any real credentials exposed to remotes, and close/archive out-of-scope exploit beads cleanly.

---

### Track 2 (P0/P1) — True Asupersync Appliance, Unified Pure-Rust TLS 1.3, Live Camera Adapters & Live Semantic Observers

#### 2.1 `RC-07` — True `asupersync 0.7.0` Structured Regions, `Cx` Boundary Discipline & Deterministic `LabRuntime` Chaos Verification
- **Current state:** `crates/fss-daemon/src/` has **1** `asupersync::` call (`observer_manifest.rs:1012` for `peer_cred()`). `DaemonSupervisor::run_until_stopped` (`supervisor.rs:475-511`) is a single-threaded blocking `loop` calling `CxTimerBoundary::sleep_cooperative_flag` (which loops on `std::thread::sleep` via guard exemption). ~18K LOC in `fss-runtime` (`StructuredRegionRunner`, `ScopedRegionWorker`, `CxNetBoundary`, `bocpd_regime`, `mcp_task`, `semantic_subject`, `config_lifecycle`) have 0 external callers. `WP-020` was false-closed via zero-Cargo `wp020_integrated_qualification.py`.
- **Target state:**
  1. Migrate `DaemonSupervisor`, `ControlPlaneServer` (`fss-ipc`), `DurableNotificationOutbox`, `ObserverSessionManager`, and `fss-dashboard --live` onto real `asupersync 0.7.0` structured regions (`ProcessRegion → PropertyRegion → { SensorRegion × N, PerceptionRegion, StorageRegion, OutboxRegion, ObserverRegion, ControlPlaneRegion }`) with bounded backpressure queues, `asupersync::net`, cooperative `Cx` timers/deadlines, and **0 `std::thread::sleep` calls** in daemon/IPC/dashboard hot paths.
  2. Eliminate ambient `std::time` / `std::env` / `std::fs` / `std::net` leaks in `fss-core` (remove 36 `std::time` hits inside prod `slo_*.rs`) and thread explicit `Cx` clock/IO/entropy authorities across `fss-daemon` & `fss-reference` hot paths.
  3. Wire `fss-runtime::bocpd_regime` live into `fss-daemon` sensor health monitoring (detecting real optical/cadence/clock regime shifts online rather than sitting as dead code).
  4. Build a real `asupersync::lab::LabRuntime` deterministic virtual-time fault & chaos suite (256+ seeds) running the **actual `DaemonSupervisor`** under reconnect storms, hanging webhooks, disk quota saturation, mid-publish crash cuts, concurrent IPC reload/stop/delete races, and privacy-mask updates racing observers — asserting 0 leaked obligations, 0 orphan tasks, 0 lost committed batches, and bit-identical replay per seed.

#### 2.2 `RC-19` — Unified Pure-Rust RFC 8446 WebPKI TLS 1.3 Module for All Transports (Retiring `experiments/unifi_tls_*`)
- **Current state:** `RC-04` built a real, audited zero-dep pure-Rust TLS 1.3 WebPKI stack inside `crates/fss-reference/src/notify/{tls13,x509,aes_gcm,ecdsa_p256,ed25519,rsa_verify,sha384,x25519}.rs` (used by notifications, S3, and `observer_net`), yet camera transports (`RTSPS`, `ONVIF HTTPS`, `UniFi Protect`) still have ZERO TLS wiring, while 10 excluded `experiments/unifi_tls_*` crates patch external `rustls` trying to solve scoped entropy.
- **Target state:**
  1. Extract the audited pure-Rust TLS 1.3 + X.509 WebPKI + staged non-fatal I/O + `Cx`-scoped entropy stack into a single canonical internal module (`crates/fss-reference/src/net/tls13/` or shared library module) supporting both `std::io::{Read,Write}` and `asupersync::io` adapters, TLS 1.3 client + local lab server, SPKI pinning, custom CA PEM, OS root CA bundles, SNI, ALPN, and `Zeroizing` key schedules.
  2. Wire it directly into: (a) **RTSPS** (`rtsps://` interleaved TCP over TLS 1.3, port 7441/322), (b) **ONVIF HTTPS** (`https://` SOAP/PullPoint/PTZ), and (c) **UniFi Protect** direct controller TLS (`unifi_direct`), eliminating any need for `rustls` in production and retiring/archiving the 10 excluded `experiments/unifi_tls_*` crates once parity passes.

#### 2.3 `RC-08` — Wire All Stranded Camera Adapters, Live ONVIF PTZ, RTP/UDP & Genuine Linux UVC Capture
- **Current state:** `crates/fss-daemon/src/sensor_network.rs:822-842` hard-stubs `Tutk` and `UniFiProtect` with unconditional `Err` and downgrades `OnvifHttp` to plaintext HTTP MJPEG; RTP-over-UDP is unimplemented (`rtsp/client.rs:710,1015` hardcodes TCP interleaved); ONVIF PTZ (`onvif/ptz_lease.rs`) has zero live HTTP/CLI/daemon wiring; UVC (`WP-040`, false-closed!) has zero `/dev/video*` V4L2 capture (`adapter_uvc_session.rs` is pure in-memory structs).
- **Target state:**
  1. Wire `fss-tutk` (Wyze Cam v4 live DTLS video), `unifi_direct` (over unified TLS 1.3 RTSPS/7441), and real ONVIF Media1/Media2 SOAP + PullPoint + lease-gated live PTZ (`prepare → revalidate → commit → observe → verify`) into `fss-daemon/src/sensor_network.rs`.
  2. Add bounded **RTP-over-UDP** transport (with explicit RTCP SR/RR, packet-loss gap witnesses, and automatic TCP fallback under `FSS-049`).
  3. Implement **genuine Linux V4L2/UVC video acquisition** (reopening `WP-040` / `GATE-020` honestly) using safe `nix` wrappers under `#![forbid(unsafe_code)]` (or explicitly documented OS-boundary capability if a safe `ioctl` wrapper crate is DEP-admitted), proving real USB webcam frame capture, unplug/replug `NotObservable` gap witnesses, and provable zero-byte audio isolation (`INV-008`, Insta360 Link / generic UVC webcam).
  4. Verify full BT.709 / full-range YCbCr→RGB matrix selection across H.264/H.265/MJPEG decode paths and wire `fss-capture-tuya` honestly (marking video lane `unsupported_oem_iotbing` until proven, never faking video continuity).

#### 2.4 `RC-14` + `SSO-12..20` — Wire Live `SSO-06`/`SSO-07` Observer Backends into `fss-daemon` & Complete Streaming Semantic Observer Vertical
- **Current state:** `SSO-01..11` closed, yet `DaemonSupervisor` (`supervisor.rs:145`) calls `ObserverSessionManager::start_default` installing `DefaultObserverBackendFactory` (`observer_supervisor.rs:1364-1386`) which **unconditionally fails closed** (`respan.span03.ws.v1:preview_wire_pending` / `no_remote_backend_configured`). Live HTTP/WS observer backends (`SystemOneObserver`, OpenAI/Anthropic/Gemini/LAN `dllm-server`/`Ollama`, Realtime WS) cannot run inside `fss-daemon`. `SSO-12..20` remain open.
- **Target state:**
  1. Replace `DefaultObserverBackendFactory` in `fss-daemon` with `LiveObserverBackendFactory` supporting `SystemOneObserver` (Respan `span-02`/`jev`, LAN `dllm-server`), OpenAI/Anthropic/Gemini HTTP & Realtime WS drivers, and `LocalFmpkObserver`, while keeping `RespanSpan03Driver` cleanly capability-gated (`preview_wire_pending`) until Respan publishes the wire spec.
  2. Complete `SSO-12` (encrypted `ObserverTranscriptCapsule` integrated into `deletion/walk.rs`), `SSO-13` (3D twin volumetric heatmap projection fixing `+6.67 m` `z=0` parallax error), `SSO-14` (`fss watch` packs + pairwise-disjoint alert fix), `SSO-15` (8-state post-effect `VisualVerificationPredicate`), `SSO-16` (VOI dynamic probing), `SSO-17` (coarse-to-fine multi-transition archive replay), `SSO-18` (disjoint conformal shadow eval & `.fmpk` distillation), `SSO-19` (Model IR v3 recurrent ops), `SSO-20` (integrated adversarial E2E qualification).

---

### Track 3 (P0/P1) — Pure-Rust ML Speed Breakthrough, Multi-Model Verifier & Real-Footage Statistical Qualification

#### 3.1 `RC-09` + `RC-20` — 5×–20× Faster Pure-Rust Perception Cascade & Second Independent Local Verifier
- **Current state:** `yolox_nano.fmpk` runs F32-only CPU at `193 ms/frame` (~5.2 FPS single-threaded); `PERF-002` multi-threading showed **0 wall-time speedup**; `fss-model-ir/src/quantization.rs` (1,426 LOC) is unwired from `OptimizedGraph`; only 1 real neural network exists in the repo (uncalibrated COCO-80).
- **Target state:**
  1. Wire persistent `ScopedConvPool` across entire graph execution + spatial column-tile partitioning for `1×1` convs.
  2. Wire `fss-model-ir/src/quantization.rs` (per-channel symmetric INT8 / group-INT4) + safe nightly `core::simd` (`#![forbid(unsafe_code)]`) into `OptimizedGraph` with exact decision-boundary conformance against `ScalarExecutor` and ONNX Runtime lab oracle.
  3. Add active-ROI motion-gated cropping + periodic full-frame heartbeat (preventing slow/crawling target misses) + zero-copy `Arc<[u8]>` frame rings.
  4. Import and conformance-check a **second distinct local `.fmpk` verifier model** (independent architecture/training lineage from YOLOX-Nano, e.g. lightweight RF-DETR-Nano or MobileNet/EfficientNet threat/person/animal/vehicle specialist) so local `$0/mo` multi-model corroboration has genuine failure-domain independence (`INV-055`).

#### 3.2 `fss-yslqz` (Promoted P2→P0) + `WP-140` (`GATE-080`) — Consented Real-Footage Episode Corpus & Calibrated Event-Level Gauntlet
- **Current state:** **ZERO** real labelled surveillance footage exists in the repo; `fixtures/evaluation/cli-smoke/*.tsv` is 15-line synthetic smoke data; **0 / 28** `SLOS.md` rows achieved; **0** calibrated `ScoreCalibration` tables exist; `WP-140` = 0/3.
- **Target state:**
  1. Capture, hash-pin, privacy-mask, and episode-label a real owner-consented multi-camera corpus covering all required hard-negative & threat slices (darkness/IR, rain/snow/foliage, headlights/glare, wildlife, residents, deliveries, crawling/crouching, occlusion, lens tamper/obstruction).
  2. Enforce property/session/actor holdout splits and **strictly disjoint uniform calibration folds** (never calibrating on disagreement-sampled clips).
  3. Run `fss-evaluate` over the real corpus to publish exact cluster-bootstrapped 95% CIs for event AUPRC, recall at `0.01/0.05/0.1/0.5/1.0` FA/property-day, time-to-detect, selective-risk/ECE, and explicit `not_observable` rates — producing the first calibrated `.fmpk` LLR tables and first **achieved** `SLOS.md` rows (`GATE-080`).

---

### Track 4 (P1/P2) — Wiring All Unwired Islands, 10× MCP Compression, Binary Consolidation (49→3), Codec Closure & FrankenSuite Integration

#### 4.1 `RC-13` — 10× `fss-mcp` `tools/list` Token Compression & Real `WorldEnvelope` Fields
- **Current state:** Live `fss-mcp` `tools/list` emits **146,453 bytes (~36,600 tokens)** on every agent session connect! `crates/fss-cli/src/agent_json.rs:714,727` hardcodes `"collapseAffordanceIds": []` and `"dominatedWorldCount": "0"`.
- **Target state:**
  1. Move deep target-specific JSON Schemas (the 15 `query` targets, `explain` counterfactual schema, etc.) out of inline `tools/list` into content-addressed MCP `resources/read` (`fss://schemas/ops/<op>/<target>.json`), keeping concise, valid top-level schemas in `tools/list` totaling **`<= 12 KB (~3K tokens)`** — a **>12× context-window savings** with 100% identical strict server-side validation.
  2. Compute real `collapseAffordanceIds` and `dominatedWorldCount` from `WorldEnvelope` in `agent_json.rs` (zero hardcoded dummy fields).

#### 4.2 `RC-10` — Binary Consolidation (49→3), Production `*slo_*.rs` Extraction (62.8K LOC), & Compact Envelope Shrink
- **Current state:** 49 Cargo binaries consume ~13–15 GiB of dev target space; 62,789 LOC of `*slo_*.rs` simulators (25 files) compile into production `src/`; `fss session open`/`orient` returns ~48.7 KB on tiny deployments.
- **Target state:**
  1. Consolidate 49 binaries → **3 production binaries** (`fss`, `fss-daemon`, `fss-mcp`) plus optional `argv[0]`/symlink shims for backwards-compatible legacy `fss-*` invocations; resolve `fss archive` vs `fss-archive` collision.
  2. Move all 25 `*slo_*.rs` files (62,789 LOC) + `transcript_equivalence.rs` (3,158 LOC) out of production `src/` into a workspace qualification crate `crates/fss-qual-sim` (eliminating 36 `std::time` hits from `fss-core`!).
  3. Shrink default `session.open`/`orient` compact responses from ~48 KB → **`<= 4 KB`** (`pulse <= 1.5 KB`) by emitting full 7-digest `ContractBasis` once on `session.open` and `contractBasisDigest` thereafter.

#### 4.3 `RC-17` — Wire All Valuable Unwired Islands (Live Graph Nervous System, SSI Combiner, `AgentStoreIndex`, Remote ATP/RaptorQ)
- **Current state:** >40K LOC of carefully built code has **0 production callers**: `fss-graph-algorithms` (36 algs, 0 imports in `fss-daemon`, 0/36 qualified against `INT-FNX-001`), `fss-projection-store::AgentStoreIndex` (`follow.rs:483` still hits `max_roots = 128`), `fss-ledger::DeterministicCommitCombiner` (full SSI write-skew/phantom detection unused by `fss-projection-store::CommitCombiner`), and `fss-object` (`atp_lifecycle`, `repair_gate`, `model_atp_activation`, `RemoteSimulator`).
- **Target state:**
  1. Wire `ALG-BRIDGE-001`, `ALG-DOM-001`, `ALG-MINCUT-001`, and `ALG-ZSET-001` directly into `fss-daemon` so camera disconnects/obstructions/mask changes incrementally recompute live single-points-of-failure and blind-spot cuts in `SituationCapsule`!
  2. Wire `INT-FNX-001` differential qualification against `/data/projects/franken_networkx` (right next door!) to qualify all 36 graph algorithms.
  3. Wire `fss-projection-store::AgentStoreIndex` into `deployment_session` & `follow.rs` (eliminating `max_roots = 128` wall).
  4. Wire `fss-ledger::DeterministicCommitCombiner` SSI certification into authoritative event/alert/deletion commit paths.
  5. Wire `fss-object`'s `atp_lifecycle` & `repair_gate` into real multi-replica ATP object-graph transport, RaptorQ repair, proof-of-retrievability verification, and graph-complete remote deletion closure.

#### 4.4 `RC-11` — High-Leverage FrankenSuite Integration, `BTI-001..009` Real Property Twin & Multi-Host DSR Release (`GATE-120`)
- **Current state:** 12/13 sibling FrankenSuite repos exist in `/data/projects/` with 0 Cargo linkage; `fss-dashboard` has no live video preview and plain-text `--tui`; `fss-search` & `fss-memory` don't exist; `BTI-001..009` have never run on a real property; `GATE-120` native release across Linux/macOS/Windows is unexecuted.
- **Target state:**
  1. Integrate the genuinely missing high-leverage FrankenSuite siblings via pinned revisions: **`frankentui`** (interactive live TUI cockpit + masked MJPEG/fMP4 MSE browser preview in `fss-dashboard`), **`frankensearch`** (`fss-search` capability-pre-filtered hybrid search), **`franken_markdown`** (`fss export-evidence` self-verifying court/insurance evidence bundles with un-reencoded GOPs + Merkle proof + privacy-mask proof + outage timeline + Ed25519 signature + offline HTML/PDF), **`eidetic_engine_cli`** (`fss-memory` operational memory with decay & trauma guard), and **`doodlestein_self_releaser`** (real native builds/signing/upload/download-verify/root-last publication across `linux-x86_64`, `darwin-arm64`, `windows-x86_64` for `GATE-120`).
  2. Formally reconcile overlapping `fss-x4a.27.*` import beads where first-party `fss-pack`/`fss-projection-store`/`fss-mcp`/`fss-model-ir` are the chosen architecture (avoiding redundant rewrites while keeping exact invariant parity).
  3. Qualify `BTI-001..009` on a real owner property `.blend` + real held-out multi-camera recordings (`GATE-070`), keeping `WP-160` honestly scoped to offline DJI `.SRT` import (`NEG-001`).

#### 4.5 `RC-21` — Media Codec & Audio Completeness Closure + Zero-Copy `MaskedFrameView` Spine
- **Current state:** 0 beads cover H.265 Main10/RExt, H.264 interlaced/10-bit/4:2:2, H.264/H.265 encoding, compressed MKV mux, or pure-Rust audio decoding/anomaly gating. Separately, `fss-daemon` currently clones decoded RGB buffers independently across privacy masking, optical health screening, local ML perception, preview thumbnails, and observer egress.
- **Target state:**
  1. **Zero-Copy Privacy-Dominant `Arc<MaskedFrameView>` Spine:** Introduce one generation-pinned immutable `Arc<MaskedFrameView>` carrying `source_custody_digest`, `calibration_generation`, `mask_binding_digest`, luma/chroma planes, and lazy masked-RGB views so **every** downstream consumer (optical health, YOLOX-Nano, 2nd verifier, live dashboard preview, thumbnails, `EgressMediaGate`, exports) shares zero-copy backing storage and **unmasked pixel leakage is structurally unrepresentable at the Rust type level** (`INV-017`, `FORMAL-009`).
  2. Explicitly implement H.265 Main10 (10-bit 4:2:0) decode, compressed AVC/HEVC MKV muxing, safe `core::simd` acceleration for H.264/H.265/MJPEG hot loops (preserving bit-exact scalar oracle parity), and opt-in pure-Rust G.711/AAC-LC energy/spectral anomaly gate (hard-off by default per `INV-008`), while formally classifying H.264 interlaced/MBAFF as `not_supported_fail_closed` with malformed/interlaced corpus proof.

---

## 4. Failure-First Adversarial Matrix, Bead-Graph Surgery & Capstone E2E (`RC-22`)

### 4.1 Mandatory Failure-First Matrix (Applies to Every Track per `AGENTS.md` Step 8)
Every implementation bead and its companion test bead MUST explicitly test and log (via structured JSONL) all applicable failure classes BEFORE claiming completion:
- **Cancellation & Drain (`INV-024`, `FORMAL-001/008`):** Cancel mid-ingest, mid-TLS-handshake, mid-inference, mid-commit, mid-S3-multipart; assert `request → drain → finalize`, 0 orphan tasks, 0 leaked obligations, 0 uncommitted publishes.
- **Packet/Source Continuity & Clock Skew (`INV-003/004/005`, `FORMAL-010`):** RTP drops, out-of-order packets, truncated NALs, camera reboot, ±30 s NTP skew; assert explicit `CoverageWitness` (`not_observable`, `certifiesAbsence = false`) and conservative interval preservation.
- **Corrupt Storage / Partial Publication (`FORMAL-002`):** Torn journal tail, corrupt packfile byte flip, `SIGKILL` before root flip, partial S3 upload; assert clean quarantine/recovery, zero silent data loss, exact root-last replay.
- **Privacy & Authority Non-Escalation (`INV-017/055/116`, `FORMAL-009`):** Mask edit mid-stream (forces observer `memory_epoch += 1` teardown), single-camera/shared-failure-domain corroboration laundering attempt, prompt injection text/sign in video frame, stale workspace/generation fence (`FORMAL-004`), duplicate/lost-ACK alert (`FORMAL-003`, `Indeterminate` never auto-resent).

### 4.2 Bead-Graph Surgery (Ending the Bead Completion Illusion)
1. **Reconcile 6 stale `in_progress` beads:** Audit and close verified-done `fss-wr7ai` (H.264/H.265 decode), `fss-x8j0v` (bundle adjustment), `fss-zczw0` (threaded conv), `fss-e85iz` (superseded by `RC-03`/`RC-18`), and `fss-rc-06-quickstart-auto-alerts-ttb99` (transferring newly caught `LAYOUT` + pairwise-disjoint bugs to `RC-16`).
2. **Repair 3 false-closed epics:** Attach explicit realization tasks under `RC-EPIC` covering the gaps left behind by zero-Cargo Python theater in `WP-040` (real Linux V4L2/UVC capture in `RC-08`), `WP-020` (real `fss-daemon` Asupersync regions + `LabRuntime` in `RC-07`), and `WP-160` (honest offline DJI `.SRT` scope in `RC-11`).
3. **Unblock the 117-bead `DOC-021` bottleneck (`fss-x4a.5.21`) & promote real footage (`fss-yslqz` P2→P0):** Ensure `bv --robot-triage` steers agents directly onto Tracks 1–4 rather than paperwork.

### 4.3 `RC-22` — Capstone Whole-System Appliance Vertical Qualification & Structured-Log E2E Suite
A single, zero-fake, repeatable E2E qualification harness (`scripts/e2e/rc_22_appliance_capstone_e2e.sh` + `crates/fss-daemon/tests/appliance_capstone_e2e.rs`) that exercises the **entire** system end-to-end with structured JSONL logs (step ID, correlation ID, latency p50/p95/p99, RSS, active obligations, exact digests):
1. Cold `fss quickstart` → `fss doctor` (passes immediately!) → `fss vault doctor` (honest probe).
2. Launch true-Asupersync `fss-daemon` ingesting 4 loopback/fixture feeds simultaneously (RTSP AVC, RTSPS HEVC over unified pure-Rust TLS 1.3, TUTK DTLS, ONVIF HTTP/HTTPS + metadata).
3. Exercise compressed-domain MV gate → `Arc<MaskedFrameView>` → `core::simd` INT8 YOLOX-Nano + 2nd local `.fmpk` verifier + live `LiveObserverBackendFactory` (loopback `SystemOne` TLS 1.3) → `fss-fusion` exact milliban LLR + Mondrian conformal decision → live `fss-graph-algorithms` blind-spot cut on simulated camera disconnect → SSI commit + `AgentStoreIndex` update → standing TLS 1.3 webhook alert (both verified delivery and lost-ACK `Indeterminate` path).
4. Connect `fss-mcp` client: verify `tools/list <= 12 KB`, run full `AOP-001..014` loop (`session_open <= 4 KB`, `orient`, `follow` past 200 roots, `investigate`, `plan`, `commit`, `explain`, `handoff`, `resume` after daemon restart).
5. Export self-verifying `franken_markdown` evidence bundle (`fss export-evidence`), verify offline, upload encrypted `.fssp` packfile to loopback TLS 1.3 S3 with Object Lock, restore cold after deleting local source, run graph-complete deletion closure, and verify `scripts/qualify.sh --lane policy` + `rust` emit passing receipts on `HEAD`.

---

## 5. Ambition Round 3 — Algorithmic & Systems Breakthroughs (`EV >= 2.0`, Isomorphism & Fallback Contracts)

Every optimization and mathematical upgrade below complies strictly with `#![forbid(unsafe_code)]`, pure-Rust closed dependency universe, explicit `Cx` authority, and `AGENTS.md` ("never optimize before the operation-cost row and semantic oracle exist"). Each carries an expected-value score (`EV = Impact × Confidence / Effort >= 2.0`), an exact isomorphism / statistical proof contract, and an automatic fail-safe fallback trigger.

| ID | Breakthrough (Source Concept) | Target Bead(s) | EV | Quantitative Target | Isomorphism / Statistical Proof Contract | Automatic Fallback Trigger |
|---|---|---|---|---|---|---|
| **A1** | **Compressed-Domain MV/CBP Pre-Gate (`OPEN-010`) + Safe `core::simd` INT8/Group-INT4 Microkernels + Morsel-Driven Persistent Worker Pool + E-Graph Op Fusion** (Conv+BN+SiLU fusion, prepacked `NCHWc` weights, spatial column tiles) | `RC-09`, `RC-20`, `RC-21` | `4.5` | `193 ms → <= 25–40 ms` full-frame (`25–40 FPS`); `>= 100 effective camera-FPS` gated on 4 CPU cores; 0 extra allocations per frame | F32 SIMD path: bit-exact (`0-ULP` or `<= 1e-6` bounded) parity vs `ScalarExecutor` + ONNX Runtime lab oracle; INT8 path: certified mAP/IoU/decision-margin bound on held-out corpus; MV/CBP gate paired with mandatory periodic full-frame heartbeat so slow/crawling targets cannot slip past | Any NaN/Inf, kernel-digest mismatch, calibration drift, or decode-budget anomaly automatically falls back to deterministic `ScalarExecutor` full-frame inference and logs a degraded `CoverageWitness` |
| **A2** | **Mondrian Group-Conditional Split Conformal Prediction + Anytime-Valid Sequential E-Values + Online BOCPD/CUSUM + Off-Policy IPS/DR Shadow Eval** (`fss-runtime::bocpd_regime` wired live) | `fss-yslqz`, `RC-09`, `RC-20`, `RC-07`, `SSO-18` | `4.2` | Exact `(1 - alpha)` coverage per `(camera, illumination, weather, zone)` slice; zero optional-stopping FA inflation on streaming alerts; `< 5 s` optical/cadence regime-shift detection | Calibrated strictly on **disjoint uniform folds** (`fss-yslqz`); e-process `E[E_t] <= 1` under null validated on 10K-hour hard-negative bootstrap; IPS/DR shadow scores strictly human-gated (`INV-074`) | Insufficient slice samples (`n < n_min`) widens to conservative uncalibrated `Indeterminate`/upper-bound band; BOCPD regime shift freezes conformal score promotion and emits `CoverageWitness` warning |
| **A3** | **FoundationDB-Style Deterministic Simulation Testing (`LabRuntime` DPOR) + Hindsight Ring-Buffer Flight Recorder + Typestate/Affine Obligation Tokens** | `RC-07`, `RC-14`, `RC-22` | `4.0` | `>= 256` virtual-time chaos seeds on real `DaemonSupervisor`; `< 1%` steady-state logging overhead with 100% fault-trigger trace dump; `0` leaked obligations / orphan tasks | Bit-identical event/state digests across repeated runs of any seed; compile-time `#[must_use]` affine typestates (`Prepared → Revalidated → Committed\|Cancelled\|Indeterminate`) enforced at region drop | If `LabRuntime` invariant or obligation-drop assertion fires in test/canary, dump full hindsight ring buffer to deterministic repro seed file; production degrades affected sensor region with isolated restart |
| **A4** | **DBSP / Z-Set Incremental View Maintenance + Persistent Union-Find Live Graph Nervous System** (`ALG-ZSET-001`, `ALG-BRIDGE-001`, `ALG-DOM-001`, `ALG-MINCUT-001` in `fss-daemon`) | `RC-17`, `INT-FNX-001` | `3.2` | `< 2 ms` incremental blind-spot / SPOF cut recomputation on camera disconnect, tamper, or privacy-mask edit; 36/36 graph algs differentially qualified vs `franken_networkx` | Exact set-and-tie-break equivalence (CGSE canonical ordering) between incremental DBSP delta maintenance and full batch recomputation across 1,000 randomized graph edit traces | Delta divergence or budget overflow falls back immediately to bounded full-graph recomputation with deterministic tie-breaks and records a drift event |
| **A5** | **Serializable Snapshot Isolation (SSI) Certification + Provenance Semirings + Indexed `AgentStoreIndex` Projection** | `RC-17` | `3.0` | Eliminate `max_roots = 128` wall (`follow` scales cleanly to `>= 10,000` roots in `< 10 ms` p95); 0 write-skew/phantom anomalies under concurrent alert/deletion/handoff commits | Equivalence oracle comparing `DeterministicCommitCombiner` SSI serialization order + `AgentStoreIndex` queries against linear full-log scan; provenance semiring tracks origin class per digest (`INV-020`) | Index checksum mismatch or SSI conflict triggers deterministic conflict error (`retry/rebase`) or safe background index rebuild from canonical `EvidenceDeltaBatch` log |
| **A6** | **RaptorQ Fountain Codes + Proofs of Retrievability (PoR) + Merkleized Court/Insurance Evidence Bundles** | `RC-17`, `RC-11` | `2.8` | Survive loss of up to `k` archive shards with zero frame loss; `< 5 s` offline bundle verification without daemon/network access | Byte-exact SHA-256 / BLAKE3 source-custody, privacy-mask, and outage-gap Merkle proof verification (`fss export-evidence --verify`) + cold-host delete-local-and-restore drill | PoR failure marks replica `degraded` (never `protected`), triggers automatic RaptorQ repair job within budget, and refuses local retention eviction until quorum is restored |
| **A7** | **Progressive MCP Schema Hydration + Compact `ContractBasis` Digest Deduplication** | `RC-13`, `RC-10` | `4.4` | `fss-mcp` `tools/list`: `146.5 KB → <= 12 KB` (`> 12×` reduction); `session.open`/`orient`: `48.7 KB → <= 4 KB` (`> 12×`); `pulse <= 1.5 KB` | 100% identical strict JSON Schema validation server-side; all target schemas retrievable byte-for-byte via `resources/read` (`fss://schemas/ops/<op>/<target>.json`); zero loss of `WorldEnvelope` protected worlds | Legacy client flag `--inline-schemas` (opt-in only, off by default) restores expanded schemas if a broken MCP client lacks `resources/read` |
| **A8** | **Zero-Copy Privacy-Dominant `Arc<MaskedFrameView>` + Pure-Rust Linux D-Bus Secret-Service + Unified Pure-Rust TLS 1.3 Transport** | `RC-21`, `RC-15`, `RC-19` | `3.8` | `>= 60%` reduction in per-frame memory bandwidth/copies; **0** `secret-tool` external spawns on Linux; **0** `rustls` / `experiments/unifi_tls_*` crates needed in production | Type-level proof (`#![forbid(unsafe_code)]`) that every consumer after privacy stage receives only `Arc<MaskedFrameView>` bound to active `mask_binding_digest`; RFC 8446 interop test suite against OpenSSL/BoringSSL lab oracles | Headless Linux without `DBUS_SESSION_BUS_ADDRESS` reports honest `unavailable_headless` and requires explicit `--backend local-encrypted` (zero silent downgrade); TLS handshake failure fails closed with typed certificate/pin diagnostics |

---

## 6. Quantitative Exit Scorecard (Before vs. After Tracks 1–4)

| Metric | Verified `HEAD` (`af6861a23`) | Bridge Plan Exit Target | Owning Bead(s) |
|---|---|---|---|
| `scripts/qualify.sh --lane policy` & `--lane rust` | **FAIL** (`capacity-preflight`, `manifest_audit`, 26 warnings) | **PASS** with retained passing receipt on `HEAD` | `RC-03`, `RC-18` |
| Compiler warnings (`clippy --workspace --all-targets -- -D warnings`) | **26** (`8` daemon + `18` reference) | **0** | `RC-03`, `RC-18` |
| Prod `unreachable!()` & CLI placeholder digests | **38** `unreachable!()` + **2** placeholder digests | **0** / **0** | `RC-18` |
| Zero-Cargo Python qualification scripts synthesizing fake receipts | **44** scripts (34,344 LOC, 0 Cargo calls) | **0** (replaced by real Rust `fss qualify` + Lean 4/TLC runner) | `RC-18` |
| `fss capabilities --json` unverified `"qualified"` claims | **49** false `"qualified"` strings | **0** (100% derived from retained passing receipts) | `RC-03`, `RC-18` |
| `fss quickstart` → `fss doctor` → `fss session open` | **FAIL** (`not_a_deployment`, missing `LAYOUT`) | **PASS** in `< 2 min`, 1 command, zero manual fixes | `RC-16` |
| `fss-daemon` `asupersync` calls / `std::thread::sleep` in hot paths | **1** `asupersync::` call / polling loop sleep | Full `asupersync 0.7.0` structured regions / **0** sleeps + 256-seed `LabRuntime` chaos pass | `RC-07` |
| Live camera protocols wired in `fss-daemon` | RTSP/TCP + plaintext HTTP MJPEG only | RTSP/TCP, RTSP/UDP, **RTSPS (TLS 1.3)**, **ONVIF HTTPS + live PTZ**, **TUTK DTLS**, **UniFi Protect TLS 1.3**, **Linux V4L2/UVC** | `RC-19`, `RC-08` |
| `ObserverSessionManager` live backend factory in `fss-daemon` | Unconditional fail-closed stub (`observer_supervisor.rs:1364`) | Live `SystemOne` / OpenAI / Anthropic / Gemini / LAN `dllm-server` / `LocalFmpk` wired (`RespanSpan03` honestly capability-gated) | `RC-14`, `SSO-12..20` |
| Pure-Rust local ML latency & real-footage SLOs achieved | `193 ms/frame` (5.2 FPS F32), 1 model, **0** clips, **0/28** SLOs | `<= 25–40 ms` full-frame (`>= 100` effective FPS MV-gated), **2 independent `.fmpk` models**, real consented corpus, calibrated Mondrian conformal tables, **real achieved `SLOS.md` rows (`GATE-080`)** | `fss-yslqz`, `RC-09`, `RC-20` |
| `fss-mcp` `tools/list` payload / `session.open` payload | **146,453 B (~36.6K tok)** / **~48.7 KB** | **`<= 12 KB (~3K tok)`** / **`<= 4 KB`** (`pulse <= 1.5 KB`) + real `WorldEnvelope` fields | `RC-13`, `RC-10` |
| Cargo binary count / prod `*slo_*.rs` LOC | **49 binaries** (~13–15 GiB) / **62,789 LOC** in prod `src/` | **3 binaries** (`fss`, `fss-daemon`, `fss-mcp`) / **0 LOC** of `*slo_*.rs` in prod `src/` | `RC-10` |
| OS Vault backend & external shell-outs | Unwired, `cfg!` lie, `secret-tool` shell-out | Wired `VaultManager`, **pure-Rust Linux D-Bus Secret-Service** (0 shell-outs), honest probe | `RC-15` |
| Unwired islands (`fss-graph-algorithms`, `AgentStoreIndex`, SSI, ATP) | 0 daemon graph imports, `max_roots=128`, unwired SSI/ATP | All wired live with DBSP/SSI/RaptorQ/PoR oracles + `INT-FNX-001` 36/36 qualified | `RC-17` |
| FrankenSuite linkage & multi-host release (`GATE-120`) | 1/13 linked (`asupersync` only), 0/4 native lanes compile Rust | `frankentui` + `frankensearch` + `franken_markdown` + `eidetic_engine_cli` + real DSR `linux/macos/windows` builds | `RC-11`, `RC-18` |

---

## 7. Complete Bead-to-Gap Traceability & Dependency Topology (Synced After 5-Pass Plan-Space Refinement)

Every item below has been materialized strictly via `br` CLI as a **completely self-contained** bead under `fss-rc-bridge-epic-tzu2o`, paired with explicit companion **Unit + Fault + E2E Test Beads** (with structured JSONL logging) and cycle-free, inversion-free dependency edges verified by `bv --robot-insights` and `scripts/dependency_dag_checker.py`:

- **Stale `in_progress` reconciliations (closed via `br close` / promoted via `br update`):**
  - Closed verified-complete: `fss-wr7ai`, `fss-x8j0v`, `fss-zczw0`, `fss-e85iz`, `fss-rc-06-quickstart-auto-alerts-ttb99` (handing off newly caught `LAYOUT` + pairwise-disjoint alert defects explicitly to `RC-16` and `SSO-14`).
  - Promoted priority: `fss-yslqz` (**P2 → P0**), `RC-07` (**P1 → P0**), `RC-21` + `RC-T12` (**P1 → P0**, cleanly separated from `RC-23` codecs/audio so zero priority inversions exist).
  - Audit comments added to the 3 false-closed zero-Cargo Python qualification beads (`fss-x4a.8.11` `WP-020`, `fss-x4a.10.6` `WP-040`, `fss-x4a.22.3` `WP-160`).
- **Track 1 (P0 Foundation & Honesty):**
  - `RC-03` (`fss-rc-03-policy-spec-drift-6leaz`, reset to `open` P0) + `RC-18` (`fss-rc-bridge-epic-tzu2o.6`, P0) + companion test bead `RC-T01` (`fss-rc-bridge-epic-tzu2o.11`, P0).
  - `RC-16` (`fss-rc-bridge-epic-tzu2o.4`, P0: `fss quickstart` `LAYOUT` + pairwise-disjoint alert hull) + companion test bead `RC-T02` (`fss-rc-bridge-epic-tzu2o.12`, P0).
  - `RC-15` (`fss-rc-bridge-epic-tzu2o.3`, P0: `VaultManager` + pure-Rust Linux D-Bus Secret-Service + honest probe) + companion test bead `RC-T03` (`fss-rc-bridge-epic-tzu2o.13`, P0).
  - `RC-12` (`fss-rc-12-security-hygiene-triage-1am4l`, P1 **owner-gated**) + companion verification bead `RC-T04` (`fss-rc-bridge-epic-tzu2o.14`, P1).
- **Track 2 (P0/P1 True Appliance, Privacy Spine, Unified TLS 1.3, Live Adapters & Live Observers):**
  - `RC-07` (`fss-rc-07-daemon-true-asupersync-ppdmh`, P0) + companion test bead `RC-T05` (`fss-rc-bridge-epic-tzu2o.15`, P0).
  - `RC-19` (`fss-rc-bridge-epic-tzu2o.7`, P0: unified pure-Rust RFC 8446 WebPKI TLS 1.3) + companion test bead `RC-T06` (`fss-rc-bridge-epic-tzu2o.16`, P0).
  - `RC-21` (`fss-rc-bridge-epic-tzu2o.9`, P0: zero-copy privacy-dominant `Arc<MaskedFrameView>` spine `INV-017`/`FORMAL-009`) + companion test bead `RC-T12` (`fss-rc-bridge-epic-tzu2o.22`, P0).
  - `RC-08` (`fss-rc-08-wire-daemon-adapters-d2vnq`, P1: TUTK/UniFi/ONVIF+PTZ/RTP-UDP/V4L2-UVC/BT.709/metrics) + companion test bead `RC-T07` (`fss-rc-bridge-epic-tzu2o.17`, P1, gating `GATE-020` `fss-x4a.2.3`).
  - `RC-14` (`fss-rc-bridge-epic-tzu2o.2`, P0: `LiveObserverBackendFactory`, bridging `SSO-12..20`) + companion test bead `RC-T08` (`fss-rc-bridge-epic-tzu2o.18`, P0).
- **Track 3 (P0/P1 Perception Speed & Real-Footage Qualification):**
  - `fss-yslqz` (P0 owner-consented real-footage corpus with disjoint uniform calibration folds).
  - `RC-20` (`fss-rc-bridge-epic-tzu2o.8`, P1: MV/CBP pre-gate + `core::simd` INT8/INT4 + morsel pool + 2nd `.fmpk` verifier) + autonomous companion test bead `RC-T09a` (`fss-rc-bridge-epic-tzu2o.19`, P1).
  - `RC-09` (`fss-rc-09-ml-perf-real-eval-f6cdn`, P1: Mondrian conformal + sequential e-values + real-footage gauntlet) + companion test bead `RC-T14` (`fss-rc-bridge-epic-tzu2o.24`, P1, gating `WP-140` `fss-x4a.20.2` & `GATE-080` `fss-x4a.2.9`).
- **Track 4 (P1/P2 Token Economy, Consolidation, Unwired Islands, Codec/Audio Closure & FrankenSuite):**
  - `RC-13` (`fss-rc-bridge-epic-tzu2o.1`, P1: 12× MCP `tools/list` compression + real `WorldEnvelope`) + autonomous companion test bead `RC-T10a` (`fss-rc-bridge-epic-tzu2o.20`, P1).
  - `RC-10` (`fss-rc-10-binary-cli-mcp-cleanup-dzl2h`, P2: 49→3 binaries, `*slo_*.rs` to `fss-qual-sim`, `<= 4 KB` envelopes, visual hydration, CLI UX) + companion test bead `RC-T15` (`fss-rc-bridge-epic-tzu2o.25`, P2).
  - `RC-17` (`fss-rc-bridge-epic-tzu2o.5`, P1: live DBSP graph + `INT-FNX-001`, `AgentStoreIndex`, SSI, remote ATP/RaptorQ/PoR) + companion test bead `RC-T11` (`fss-rc-bridge-epic-tzu2o.21`, P1, gating `INT-FNX-001` `fss-x4a.27.56.13`).
  - `RC-23` (`fss-rc-bridge-epic-tzu2o.26`, P1: H.265 Main10, compressed AVC/HEVC MKV mux, `core::simd` codec loops, opt-in G.711/AAC-LC gate, fail-closed interlaced proof) + companion test bead `RC-T16` (`fss-rc-bridge-epic-tzu2o.27`, P1).
  - `RC-11` (`fss-rc-11-frankensuite-evidence-bti-0xa11`, P2: `frankentui`/`frankensearch`/`franken_markdown`/`eidetic_engine_cli`, `BTI-001..009`, 10/10 Lean-to-Rust replay, DSR `GATE-120`) + companion test bead `RC-T13` (`fss-rc-bridge-epic-tzu2o.23`, P2, gating `GATE-070` `fss-x4a.2.8`).
- **Track 5 (Capstone Gate & Release Candidate Closure):**
  - `RC-22` (`fss-rc-bridge-epic-tzu2o.10`, P2: Capstone Whole-System Appliance Vertical Qualification & Structured-JSONL E2E Suite — depends on all 14 autonomous companion test beads `RC-T01..03`, `RC-T05..08`, `RC-T09a`, `RC-T10a`, `RC-T11..13`, `RC-T15`, `RC-T16`).
  - `GATE-120` (`fss-x4a.2.14`, P0 Release Candidate) depends on `RC-22` (full appliance vertical E2E) + `RC-T14` (real-footage `GATE-080` gauntlet) + `RC-T04` (post-owner security hygiene).

</details>
