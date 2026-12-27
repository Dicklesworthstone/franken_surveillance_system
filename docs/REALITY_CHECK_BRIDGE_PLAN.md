# Reality check and bridge plan for Franken Surveillance System

## December 27 · What can an operator safely hand to someone else?

**Keep earlier recursive evidence bundles private.** On the previous
installed command, an event ID absent from the site still produced a report
that verified offline. Its mask statement accompanied all 2,510 bytes of the
original recording. No recipient should rely on that statement. Preserve old
copies for review and follow the [replacement procedure](EVIDENCE_EXPORT.md).

At `365b2b2cf`, RC-194 requires a specific approved disclosure, a matching
recipient, a declared time and fresh destination approval. A report can
contain original media only through the separate whole-source path. A person
who controls the report can reproduce its consistency signature. Keep the
expected root independently. Verification establishes neither the author's
identity nor the latest state of an offline site.

| Check | Result and remaining limit |
|---|---|
| [RC-T189](../tests/test_rc_t189_evidence_reports.py) and RC-T183 against the installed CLI | Both runs passed nine tests. The site was offline. Four verifications of the 30,428-byte disclosure used 36 read calls each and took 256–409.4 ms under tracing. The independent reader checked the original package, every report file, recipient, missing coverage and the absence of a mask assertion. |
| [Two recorded streams](../crates/fss-cli/tests/search_and_memory_tests.rs) and the original-media contracts | All 81 tests in seven targets passed. One masked event and an unrelated source shared storage. Altering any of 12 required report files caused refusal. The whole-source test verified a separately approved 4,215-byte report in 351 ms. These are synthetic or repository recordings. |
| Appliance capstone | RC-22 reached and passed offline verification and a one-byte tamper test. It then failed the source check. The legacy policy reader reported 977 replacements and 86 additions against the frozen base. A separate release guide mirror really had drifted. RC-195 restored that mirror and paired full policy with the ADR-0013 layered audit in both drivers at `5e94a2585`. |
| Formal and release evidence | Ten Lean proofs and two bounded TLC runs passed. The JAR digest was `660e7b331afbf57249801377f8352d12d953c838bf94e1dedd6b4c42bc6766c8`, distinct from the older run in [the model notes](../proofs/tla/README.md). RC-T13 refused a partial native matrix. Device, consent and native release gates remain open. |

Reproduce the process checks with the directory created by
`scripts/package_cli.py --build debug --require-clean` in `bin`.

```bash
FSS_BIN="$bin/fss" FSS_TRACE_REPORT=1 python3 -B -m unittest -v \
  tests.test_rc_t189_evidence_reports tests.test_rc_t183_cli_diagnostics
```

The Linux traces under `qualification-artifacts/rc-dec26/` are local evidence.
`v194b.jsonl` and `v194review.jsonl` have SHA-256 values
`16ec69365bfe31ea894587881d7ced1088d10cde0b30aaad23b7ebfec488c5e6`
and `4e3938292393edeae2f91d28b947b62f9c7c944e2f51a9302a3cbc007d9e2967`.
Approvals bind the destination. Compare each report against its own approval.

## December 27 · What changed for an operator returning after a restart?

* **Storage and decisions.** At `52c1d325b`, an approved held image and
  a deleted peer survived migration and rebackup. The [32-step installed
  test](../tests/test_rc_t186_migrated_retention.py) at `1a7394379` replayed
  twice with equal decision results. A missing tombstone directory cannot
  support a negative read. The recorded writer now refuses native layout
  before offering a preview. RC-187 still owns that missing writer.
* **Agent replies.** [RC-T152](../tests/test_rc_t152_plan.py) exercised 344
  responses, RC-T167 another 206 and RC-T153 another 32 against the
  operation and frozen registry on the installed `a5dacd873` build. A valid transport refusal
  still has to name the right operation, exit, evidence and retry class.
  RC-178 and RC-185 separately track polling, cancellation and the
  distinction between a lost acknowledgement and a rejected request.
* **Brief updates.** [RC-80 and RC-112](../scripts/e2e/rc_pulse_widths.py)
  at `a5d81cd8d` checked 118 widths each for pending, verified and
  disconnected replies. The three 1,536-byte heartbeats referred to
  39,074, 37,773 and 35,732 bytes of full output respectively. A byte
  ceiling does not establish correctness or latency at fleet scale.
* **Operator notes.** Thirteen physical entries could represent one
  request. A changed claim under the same ID reported success and vanished.
  At `21575384a`, the [history tests](../tests/test_rc_t188_operational_memory.py)
  cover exact retries, a torn append, contention, lifetime edges and legacy
  compatibility. A local note never proves an observation. A trusted prior
  head is still needed to distinguish replacement from an older history.
* **Model review.** The [opt-in second model](../models/squeezenet11-verifier/README.md)
  now consumes an actual retained proposal. The independent optimized test
  compared the crop and every scalar logit in 4.57 seconds. Four recorded
  process checks passed. This establishes a reproducible review path.
  RC-95 still needs calibration, held-out outcomes and an operational cost
  comparison before it can inform a production threshold.

## December 27 · Why is Rust qualification still open?

The pinned Linux workspace at `6688e6930` passed formatting, all-target
checking and strict Clippy. Running every target with `--no-fail-fast`
gave **20,839 passed, 7 failed, 72 ignored**. The first two rows below
come from one MCP target. These debug-build measurements on a shared
machine locate failures. Production qualification requires the actual
profile, environment and workload.

| Failing workload | Observed | Required |
|---|---:|---:|
| Warm session orientation p99 | 61.612 ms | <10 ms |
| Four agents and eight cameras p99 | 243.620 ms | <15 ms |
| Incremental topology update p95 | 2.450 ms | <2 ms |
| Publish one 60-frame GOP | 157.12 ms | <150 ms |
| Open the 10,000-session store | 12.045 ms | <10 ms |
| Open MVCC after one million logical changes p95 | 267.131 ms | <15 ms |
| Full V2 Brief after migration | 1.286× and 598.710 ms p99 | ≥5× and <10 ms |

The full exit-101 log is `qualification-artifacts/rc-dec26/workspaceFMT.log`,
SHA-256 `1750f47a083ac40c849600b5d2335aff74ea6ea51bc5e95d72fe1bbed82c20c4`.
For RC-192, repeat the 1,000-update differential trace and compare
the actual graph witnesses before changing the incremental path. Eight
of 25 fixed-CPU debug runs exceeded the threshold. All 25 initial optimized
runs met it. Keep both observations and the original gate.

## December 27 · Can every promised camera handoff be accounted for?

RC-179 and RC-T174 cover the installed offline forecast. At `a5dacd873`
the scene command counts up to 16,384 routes but stops adding motion paths
at 64 slots, including a limited allowance for stopping. A later off-path
branch could disappear before the camera forecast. At `e6d828939`, both
installed names refused an incomplete frontier before publication.
[RC-T174](../tests/test_rc_t174_world_forecast.py) checked 40 invocations
including eight overflows and ten occupied destinations. At `23687f6e4`
the scene compiler and consumer also agreed on the shared edge of a
five-by-three mesh, where a rounding error had rejected a valid point.
The compiler emits the same bounded twin format that the reader accepts.

RC-97 and RC-T90 cover a separate question. The supervisor helper accepts
a destination and sets a fixed 1,200–3,400 ms interval. The installed daemon
has no observed source feeding that helper. A useful forecast needs a
current rig, observation prefix and timing evidence, followed by a frozen
prediction and independent later outcome. Until then the twin compiler and
offline projection stand on their own. Neither supplies a live observation.

## December 27 · How much faster is the same Brief request after migration?

**1.54× for the full run. The gate requires 5×.** At `d81bf9179` the two
formats each answered 30 requests for the same Brief and decision fingerprint.
Divide the sum of V1 durations by the sum of V2 durations. With 30 samples,
the p99 is the slowest request. The warm counter check passed separately.
It cannot stand in for the Brief.

| Run | Brief speedup | V2 Brief p99 | Final MVCC p95 | Final Merkle p95 | Acknowledged / recovered |
|---|---:|---:|---:|---:|---:|
| Full, 1,000,000 changes | 1.538128× | 96.736 ms | 374.816 ms | 103.567 ms | 2,720 / 2,811 |
| Fast, 100,000 changes | 1.808096× | 115.105 ms | 12.120 ms | 25.540 ms | 5,985 / 6,244 |

The shared host missed the 10 ms Brief target in both runs. For each of five
restart milestones the reader now counts all five opens, checks the exact
checkpoint and takes the fifth order statistic for p95. Only the fast MVCC
open met the 15 ms target at the final milestone. Repeat on controlled hosts
before drawing a regression or capacity conclusion.

Run `scripts/lanes/scale_benchmark.sh` and repeat with `--fast`. RC-T171 and
RC-T172 recomputed both results from the eight hashed inputs per run. Each
producer exited 101. Both original reports recorded FAIL. Across both runs,
82 altered copies failed before publication, including swapped clocks,
missing samples and changed request parameters with recomputed hashes.
All 56 cuts per run passed, with 224 progress events, 40 pack scrubs, ten
projection replays and no loss of acknowledged work. Recovery counts can
include commits whose acknowledgements did not reach the caller.

The local `scale_benchmark_report.json` files under
`qualification-artifacts/rc-dec26/` are in
`scale177-bundle/run.Jl2UUVEl` (SHA-256
`8eeda835acbe3c1a4589faacb82dc22fc297d8d4c8bf73304190c47b75e600bb`)
and `scale177fast-bundle/run.6qp7VkAS`
(`d0d299a77cb58d66ffabc90aea67512fa89a4ad5473819852e754a4004852446`).
The earlier six-input runs below remain useful for recovery history only.

## December 27 · What did the million-change run survive?

**The storage cuts recovered. Both timing runs failed.** On Linux x86_64,
the release build of `1cb76cd06` ran the real
[scale lane](../scripts/lanes/scale_benchmark.sh) once with no arguments and
once with `--fast`. Each process exited 101. Independently running the lane's
reader over the six untouched inputs from each invocation returned 1 both
times. The 15 ms p95 limits still apply to each cold open.

| Workload | Waves | Published roots | Events | Full scrubs | Ingest seconds | Peak MiB | MVCC p95 | Merkle p95 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 1,000,000 logical changes | 201 | 104,520 | 5,000 | 4 | 111.316 | 143.91 | 72.621 ms | 54.467 ms |
| 100,000 logical changes | 21 | 10,500 | 1,000 | 1 | 6.380 | 36.555 | 11.994 ms | 19.899 ms |

RC-134 and RC-T127 independently checked the five ordered groups of ten
storage cuts and six migration cuts. Each run recorded 224 transitions,
including the observed signal, acknowledgements, recovered prefix and digest
of each verified row. Full and fast runs respectively acknowledged 5,474 and
6,170 items. The sums of the recovered counts were 5,659 and 6,427. There was
no reported loss of acknowledged work or partial publication. Each run
completed ten compactions, ten projection replays and 40 applicable pack
scrubs with zero residual orphans. The ten ledger-only cuts had no pack.
All six migration cuts retained the incomplete marker and refused activation.
The reader rejected 32 independently changed copies before emitting a report.

The local reports under `qualification-artifacts/rc-dec26/` are
`rd134/run.nK5AoVRr/scale_benchmark_report.json` (SHA-256
`2e4a02d41d14fbd606828cd6cb0e5a5c61772d8e7770680e2cb8a6736e651fe4`)
and `rd134fast/run.IJ7go2LW/scale_benchmark_report.json`
(`876db8b2bd07189431cda3be7bb546cd947045b37b8eb3015750a89c13e0c9dc`).
Use `PYTHONPATH=.:tests python3 -B -m unittest test_qualify_lane_wiring.TestScaleEvidence`
to exercise the reader independently of timing. These are diagnostic runs on
a shared machine. Neither run established a 100-camera service level.

**Discard the reported 360,991.71× migration speedup as an agent claim.**
The denominator measured a warm lookup of three counters and rounded the p99
down to zero microseconds. The numerator read the entire deployment, built a
Brief capsule and computed a decision fingerprint. RC-176 requires the same
request and decision work across both formats. Preserve the two original
reports for comparison.

## December 27 · Which privacy policy applies after a storage change?

**Read the current binding for disclosure. Keep the original analysis basis for
historical coverage.** Three separate failures broke this distinction. On a
13-batch migration, the immutable V2 reader returned an empty object map where
the last-write oracle found 23 revisions. After restoring the map, the mask
reader looked for V1 payloads in a native site. After correcting custody, a
migrated recording still rejected its valid historical analysis anchor.

On Linux at `2efd41b6e`, 43 tests passed across the four targets below. I ran
the 12 operational tests again with the installed CLI and MCP server. Their
SHA-256 digests were
`c4dda722dc8cdfbd4c7489adec556ed4cad3d4e6bdfded3a330e1ea625fdac16` and
`8d8b042d3d250e5506208b3faf750451ef4dc6fc4de78e7864cc4176ae805359`.

| What a reader can rely on | Observed work and refusal boundary |
|---|---|
| [RC-T168](../crates/fss-reference/tests/migration_v1_to_v2_contract/verified_basis.rs) matched both maps to an independent last-write fold, including a second-generation mask and a key that never existed. | Open plus revalidation used 47,348 bytes and 14 reads on V1, 54,128 bytes and 89 on migrated V2. The [empty and populated native cases](../crates/fss-reference/tests/rc_t66_v2_backup_contract.rs) used 696 bytes over 11 reads and 3,340 over 15. Cancellation, short budgets, a changed head, a torn tail and corrupt bytes withheld results. |
| [RC-T169](../crates/fss-cli/tests/operational_mcp_targets_contract/masks.rs) matched CLI query, privacy list and MCP. The current generation covered 768 pixels. | Immutable policy and predecessor checks used 6,921 bytes in 40 reads on native generation one and 35,846 in 94 on mixed generation two. The [negative cases](../crates/fss-reference/tests/rc_t66_v2_backup_contract/masks.rs) refused wrong types, identities and deletion. No authority to declare absence or dispatch followed. |
| RC-T170 preserved the actual earlier coverage through a native policy change. | Only the verified migration prefix can use its V1 basis. A changed state root, epoch, site, sequence, missing receipt or later native republication failed. A current policy cannot fill an old gap. |

Reproduce from that commit with `cargo test --locked --offline -p fss-reference
--test migration_v1_to_v2_contract --test package_detect_immutable_contract
--test rc_t66_v2_backup_contract -p fss-cli --test operational_mcp_targets_contract
-- --nocapture`. The local logs `pin175-tests.log` and `p175-inventory.log`
under `qualification-artifacts/rc-dec26/` have SHA-256
`55297d3e8f28e5ed15f8dc7e62f96dc2401a607d95adff0f32676852ed20dc14` and
`2e0100b629f9ae8a6acde7f782396e29b43f1448b5a17844e0a7c34793449f7b`.
These are bounded reference checks. Other object consumers need their own
custody checks. No device or release qualification follows.

## December 27 · Can the next operator read history without inheriting authority?

**Yes for approved V1 session history. Native alert delivery remains unavailable on
this path.** On `648ca72fb`, 21 of 25 alert controls produced the wrong diagnosis.
Sixteen exposed a private path and four advanced a private clock before admission.
On `73aca7df1`, a clean Linux debug install gave the following results on two runs.
The archive passed the manifest audit with 9,982 entries and effective SHA-256
`d41aef391b86f8a687df93863f93be3ed3b4d1d4993fd18e8ce93974e15766a6`.

| Operator question | Observation | Boundary |
|---|---|---|
| Can I carry session history across the storage change? | [RC-T166](../tests/test_rc_t166_migration.py) exercised 17 transfers per run. Two succeeded and 15 refused, including eight live owner locks. Sixteen cold CLI and MCP observations checked historical access. | The operator must authorize originals and pin the source plan. [Historical inspection](deployment_backup.md) has its own route. A copied session cannot authorize a live operation. |
| What does an unsuccessful alert request change? | [RC-T167](../tests/test_rc_t167_alerts.py) exercised 103 CLI and 103 MCP cases per run. The 196 writer refusals comprised 56 unsupported, 28 restored and fenced, 70 invalid and 42 busy cases. No site change, path disclosure or receiver contact was observed. | Ten read-only waits still returned the retired precondition ID. RC-158 owns the repair. RC-T167 stays open. These results establish refusal behavior only. |
| Did the existing paths survive? | All 37 V1 effect tests and 48 migration and backup tests passed, including six interruptions during publication. The installed programs also passed the 344 plan observations again. | Synthetic inputs and local processes. No live grant, hardware, cross-host delivery, release or durability qualification follows. |

Use the same installed `FSS_BIN` and `FSS_MCP_BIN` for both scripts. Set
`FSS_TRACE_MIGRATION=1` for the byte accounting. One approved transfer in the second
run moved 27,566 logical bytes. The traced process read 418,536 bytes including loader
traffic, wrote 31,653 and took 710 ms. Neither install attempted a network connection
during the traced transfers. The first alert run had CLI and MCP p95 elapsed times
of 113 and 154 ms. These are whole-process costs on this host.

The second run is retained locally under `qualification-artifacts/rc-dec26/`.

| File | SHA-256 |
|---|---|
| `t166-v172.jsonl` | `d1885d4a0251dd28514cb7718ea410d054460dd2291038c48aabdc7f3c03eff1` |
| `t167-v172.jsonl` | `c503760f8d68e9782745781e5d130845582e3a67f4d91eb9788c46bbe788b242` |
| Installed `fss` | `91a3657fb05bec3d748e71494e4e23d243893d3e6246577246beb80a4c89ed86` |
| Installed `fss-mcp` | `683c8737dc696fc4ae1b69ab78a53688c43b2716d58fdae844a692291611f6f3` |

## December 27 · Can the next operator finish the plan?

**Reference behavior only.** On `648ca72fb` a native mission request went looking for a
V1 journal. Retrying could never recover that journal. On `3a1d471c2`, the installed
CLI and stdio MCP choose the existing owners before AOP-007 closure, mission binding
and assessment. The operator can now distinguish a missing plan, revoked session,
busy writer, read-only mount, historical store and incomplete recovery. A session
alone still cannot approve an external alert.

| Observation on the clean archive | Limit of the result |
|---|---|
| [RC-T152](../tests/test_rc_t152_plan.py) compared 172 pairs across both storage generations. All 344 responses matched the expected disposition, anchor, proof and registered envelope. No private deployment path appeared. | Synthetic commissioned sites and a recorded MJPEG frame. 232 writable calls and 112 read-only calls. The only inventory changes were 48 session clock updates for valid requests against live, writable sessions. |
| One attempt per process. CLI p95 was 186 ms and MCP p95 was 185 ms. Largest outputs were 4,375 and 6,239 bytes respectively. | Whole subprocess elapsed time on a shared Linux host. No fleet latency or cost qualification. CLI refused with exit 5. MCP returned a tool refusal within a successful transport. |
| [Six owner tests](../crates/fss-reference/src/deployment_session/tests/plan_lock.rs) covered native withdrawal, late authority changes, physical replacement, cancellation, expiry and exclusion. [37 effect tests](../crates/fss-cli/tests/agent_effect_cli_contract.rs) passed with the installed programs, including approved metadata, a racing preparation and cold terminal retry. | The owner tests used the worktree build. The effect suite used its compiled harness with the two clean executables bound at Cargo's expected paths. An approved cancellation publishes one reachability record. Closure and retries must leave it unchanged. |

To repeat the comparison on Linux, package a fresh export of `3a1d471c2701a3037b050b7f97e1c4783e398d86`
using `python3 -B scripts/package_cli.py --build debug --require-clean "$bin"`, then run
`FSS_BIN="$bin/fss" TMPDIR=/tmp python3 -B tests/test_rc_t152_plan.py -v` with `bwrap` available.
Keep stdout as JSONL. Each row contains the two executable digests, site inventory commitments,
anchor, expected and actual identities, elapsed time, attempts, response length and digest.
On this host the retained run is `qualification-artifacts/rc-dec26/t152-clean157.jsonl`
(SHA-256 `eb42381526e8cae018a0c26cbe6a914851bd4be7bc66e2976912d6cb10dd1b30`).
Re-execution changes clocks and file identities. Compare semantics and within-run continuity.
The archive records a content admission digest. It carries no Git qualification identity.
RC-158 tracks the older precondition identifier separately.

## December 22 · Can a second operator rely on an installed site?

**Keep `reference_implementation_unqualified`.** An operator can work with bounded local evidence.
The project has yet to demonstrate continuous, calibrated detection across a real property, with
recoverable effects and a second operator able to finish the same incident after a crash. Start
with that incident. The most important missing test is whether each advertised feature changes
what happens to it when invoked through the installed programs.

**Where to start.** A loopback trial can now take one known input through a signed local
notification and restart. Before entrusting an incident to a second operator, reproduce
the [backup refusal after the first daemon run](#what-changes-after-the-first-daemon-run)
and the [cost of retaining a pending duty](#delivery-acknowledgement-and-the-operators-next-read).
Require the successor to find that duty from the surviving copy alone. Keep external
dispatch disabled until it can distinguish an accepted send from one independently verified.
The [handoff test](#one-acceptance-test-for-the-first-operator-handoff) gives the stop rules.

**Use the [dated handoff](SESSION_HANDOFF_2026-12-22_REALITY_CHECK.json) to reproduce the checks.**
It identifies the source, program, inputs and negative controls for each stage.
The measurements span multiple revisions. Read the result for the revision
being evaluated before using an older failure as a current diagnosis.

| Question for the next operator | What the experiment established | Remaining decision |
|---|---|---|
| Can I review existing evidence? | [Replay](#installation-and-incident-replay) works on bounded recordings. [The edited films](#does-the-new-page-reproduce-the-incident) reproduce the decision. Their evidence identifiers depend on the model generation. | Preserve the original model and evidence chain. Require a matching replay before joining generations. |
| Will this installation supervise the listed camera? | The [installed parser](#which-problems-from-the-interrupted-review-still-reproduce) recognizes six adapter names. It rejects two other advertised names. | Require a supported configuration, continuous evidence, loss and shutdown for the exact tuple. |
| Is a duty still open? | [Stopping the journal partway through a record](#what-a-second-operator-sees-at-a-fixed-ledger-head) makes the live view withdraw its previous answer. Completing verification changes the result without a new ledger entry. | Prove the same transition after restore. Require an independent receiver observation before treating an uncertain send as resolved. |
| Can I recover after losing the original host? | The [commissioned backup](#what-changes-after-the-first-daemon-run) has stricter requirements than a core-only restore. | Run the [two-source handoff](#one-acceptance-test-for-the-first-operator-handoff) without producer state. Keep dispatch off on a partial copy. |
| Does a search result belong to this site? | [Two sites at sequence 3](#can-the-next-operator-trust-the-search-results) produced the same result after a mismatched index was introduced. Compact responses also lost search warnings. | Confirm the original event and authority root. Require independent verification of the restored index before relying on it. |
| Does a pass qualify this build? | The [source readers](#do-all-three-readers-admit-the-same-source) distinguish an archive from a checkout. The [workspace](#which-findings-survived-a-second-clean-build) still misses gates. | Keep the Linux, macOS and Windows proof obligations separate. Require one release built from the admitted closure. |

**Would completing the queue as it stood suffice? No.** At
`4d11620898466b25b7616969e4e5badb795891f1` the [issue export](../.beads/issues.jsonl) had
1,554 closed, 574 open, 31 in progress, 13 explicitly blocked and one tombstone. That leaves
605 open or in progress and 618 unfinished. The 202 numbered bridge children included 151
closures. Dependencies also block work whose literal status is open. Readiness counts use
different denominators. Neither completion percentage nor forecast is a release metric.

**No whole goal lacks a Bead.** All 25 goals, 15 scenarios and 14 gates have individual owners.
Only GOAL-016, NS-4/5 and GATE-000/010/050 were closed among those rows. The holes are smaller
and more consequential. A closed proof can compare two copies of the same substitute, accept an
incorrect mathematical answer or never enter the installed path. Completing the remaining
descriptions literally would leave those counterexamples intact. A broad request to qualify a
goal provides no executable test of a particular claim.

**Reading this audit.** The [plan](../COMPREHENSIVE_PLAN_FOR_FRANKEN_SURVEILLANCE_SYSTEM.md)
and [errata](PLAN_ERRATA.md) identify the promises. Registries and versioned schemas prevail.
The audit is anchored to the commit above, before this review changed any issues. Use
`git show 4d1162089:<path>` for the evidence below. Older dated sections retain their original
scope. In particular, the December 18 working tree and the earlier review of `5a757d248` describe
different inputs. Neither old green tests nor old failures automatically carry forward.

### Vision checklist

The source for row N is GOAL-N and its owner `fss-x4a.1.19.N` (decimal suffix). Each last
column names the next observable result and an additional bridge owner. RC numbers refer to
titles under `fss-rc-bridge-epic-tzu2o`, not database suffixes. **Partial** means a useful
subset exists. **Unproven** means the decisive comparison is missing. **Wrong approach** means
the current proof or calculation admits a concrete false result. These are product-level
judgments. Narrow successes and stubs are identified separately below.

| Goal | Promise | State and evidence boundary | What would change the verdict |
|---|---|---|---|
| 001 | Owner-authorized heterogeneous capture | Partial. Six daemon input kinds. The Linux UVC negotiation path is a stub. | RC-93/76/96/70. Admit an exact device tuple, lose it, quarantine drift and recover without losing the gap. |
| 002 | Source and timing truth | Partial. Retained native sources carry custody. A local read counter cannot witness camera sequence or time. | RC-55/75/93. Trace packet loss, skew, reset and unknown intervals from source through review. |
| 003 | Low latency | Unproven. Decoder and proxy work do not measure presentation. | RC-65/103. Measure the same authorized frame on a display, including queue drops under pressure. |
| 004 | Calibrated mesh | Partial. Correspondences and a supplied ground plane exist. Forecast input still supplies the destination. | RC-97/56. Freeze prediction before a withheld camera observation and test drift and abstention. |
| 005 | Rare-event security quality | Unproven. Two trained packages, no sealed property outcome study. | RC-95/T14. Compare the real cascade with the detector alone on unseen properties and nights. |
| 006 | Explicit observability | Partial. Coverage witnesses exist. A second sensor or a new epoch can change which claims survive. | RC-54/70. Silence one of two contributors and require scoped uncertainty through restart. |
| 007 | Explainable event truth | Wrong approach for causal explanations. A declared empty adjustment set leaves a backdoor path open. | RC-102/55. Reject unsupported interventions and preserve the original event explanation. |
| 008 | Crash and retry correctness | Partial. Local journals exist. No single proof joins ambiguous delivery, archive and cold handoff. | RC-55/69/72. Kill at each durable boundary and let another process resolve one obligation. |
| 009 | Privacy by construction | Partial. Supervisor mask checks exist. Derived copies, observer history and inaccessible backends extend the boundary. | RC-54/66/86/88. Revoke one shared source and enumerate survivors, holds and blockers. |
| 010 | Economical storage and compute | Unproven. Simulated costs and a constant allocation counter cannot price a camera-month. | RC-58/77/103. Recompute energy, repair reads and spend from measured intervals and dated prices. |
| 011 | Efficient agent work | Partial. Local operations exist. The join benchmark divides tuples by seeks. | RC-100/68. Compare equal answers, time, bytes, work and operator interventions for complete tasks. |
| 012 | Deterministic diagnosis | Partial. Source and tree digests exist. The standalone clean check misses an untracked file. | RC-89/53. Reconstruct the inputs and rerun after a one-file change using a separate reader. |
| 013 | Honest readiness | Wrong approach for reachability. A symbol can witness an unrelated capability. | RC-98/61/99. Withdraw the sole executable producer of a feature and require its public status to fall. |
| 014 | Graceful degradation | Partial. Cancellation and capacity controls exist. The controller storm measures a simulated schedule. | RC-78/99. Starve consumers, expire a deadline and verify bounded shutdown and visible losses. |
| 015 | Learning from deployment | Partial. Past-incident warnings reach agent views. Live search and future benefit remain separate. | RC-92/67. Retract evidence and measure reviewed proposals on untouched future tasks. |
| 016 | Safe extension | Partial. A closed protocol proof covers a finite vocabulary. A library adapter may still be unselectable. | RC-91/96. Check installed discovery, dispatch, refusal, cost and replay per advertised mode. |
| 017 | Local release authority | Unproven. Local lanes exist. No complete same-source Linux, macOS and Windows matrix. | RC-53/71. Reopen packages and receipts off-host and withhold publication if one cell changes. |
| 018 | Research value | Partial. Reproducible finite oracles exist. A one-sided assertion can certify a wrong answer. | RC-95/100/101/102. Publish independent baselines, adversarial inputs and reproducible differences. |
| 019 | Agent legibility | Partial. Typed views and hydration exist. Compactness alone cannot prove a correct next action. | RC-55/80/85. Execute the offered continuation unchanged under the remaining allowance. |
| 020 | Cognitive economy | Wrong approach for the advertised guarantee. A feasible probe set achieves 73 out of 120 while claiming 100%. | RC-90/101/68. Price the full task and verify feasible alternatives and the certificate independently. |
| 021 | Epistemic discipline | Wrong approach for tail risk. The finite transport example yields 1,000 instead of 120. | RC-102. Check residual worlds, cost units and non-identifiability in every projection. |
| 022 | Accretive continuity | Partial. Session and backup paths exist. Reconstructing one site plus outstanding work needs independent custody. | RC-55/69/73. Restore elsewhere, rebase stale handles and classify pending effects. |
| 023 | Multi-agent coherence | Partial. Session allowances and a separate escrow implementation exist. | RC-90/55. Race two processes for the last grant, interrupt one and audit the durable balance. |
| 024 | Epistemic ergonomics | Partial. Warnings and compact views exist. End-user recovery after drift is unmeasured. | RC-85/68. Require a second reader to distinguish hidden, stale, unknown and absent evidence at each limit. |
| 025 | Agent accretion | Unproven. A reusable memory row cannot establish improvement. | RC-92/67. Show held-out benefit per unit cost with no safety, privacy or evidence regression. |

### Scenarios, gates and the owner of the next experiment

Each NS-N has owner `fss-x4a.5.58.N`. The repeated legacy headings resolve to 9 and 14,
10 and 15. Keep the finite NS-4 and NS-5 results. They do not establish property readiness.

| Scenarios | Exercise in one installation | Decisive observation and owner |
|---|---|---|
| 1 perimeter, 2 resident, 3 silent camera | Stage a threat and benign activity, then withhold one view in each. | Detect or explicitly abstain, avoid identity inference, remove affected absence claims. RC-95, RC-T14, RC-70. |
| 4 firmware, 5 calibration | Change one approved generation, then one camera pose. | Quarantine only affected intervals and invalidate dependent forecasts. Preserve earlier custody. RC-70, RC-97, RC-56. |
| 6 archive, 7 overnight review, 8 deletion | Interrupt one reviewed incident between remote completion and local acknowledgement. Then request a permitted deletion with a held copy. | Recover the correct root independently, explain the event without authorizing action, enumerate exact deletion blockers. RC-55, RC-69, RC-66, RC-88. |
| 9 cold start, 10 hard budget, 11 rebase | Start with no transcript. Spend a small grant, change rights and resume under a different reader. | Bound first answer, retain contrary evidence, refuse stale plans and name a feasible next step or a stop. RC-84/85/90/101. |
| 12 collaboration, 13 learning | Give two agents overlapping evidence and distinct grants. Review a proposal on later tasks. | Measure duplicate work, enforce separate authority, preserve replay and compare against no learning. RC-90/92/67. |
| 14 host loss, 15 cheapest decisive probe | Lose both host and chat after a paid read and an uncertain effect. Let the successor choose among correlated probes. | Reconstruct obligations once, price all alternatives and compare to exhaustive feasible choices. RC-55/68/69/101. |

Gate owners are `fss-x4a.2.1` through `.14` in registry order. Keep 000 constitution, 010
walking skeleton and 050 model reference as bounded results. 020 needs negotiated acquisition,
030 a network mesh with custody, 040 durable restore, 060 correct event delivery, 070 calibrated
forecasts, 080 a sealed threat evaluation, 090 owner-approved adapter evidence and 100 a
permitted capture/import trail. 110 requires operator task completion, 115 reasoning under
loss and cost, and 120 the entire native release. A later gate cannot repair a missing premise.

### What the December 19 closures actually exercise

I traced the daemon manifest, command dispatch, supervisor, CLI and MCP callers, looked for
public types and calls outside their defining modules with text and Rust AST searches, then read
the assertions in RC-T82 through RC-T96. A missing match alone cannot rule out a generic caller
or code generation. The test for overturning an integration finding is a supported invocation
whose persisted result changes when the named producer is removed. Tests and qualification
simulators are valid evidence for their own boundaries.

Paths in this table are relative to `crates/` unless prefixed by `scripts/`. The suffix pair
identifies the implementation and independent test issues. Keep the narrow results when reopening
an unmet contract.

| Pair | What survives review | What the proof misses |
|---|---|---|
| RC-89/T82 · .173/.174 | `scripts/tree_admission_check.py` checks tracked changes and missing paths. | Lines 227–256 omit untracked paths. `scripts/package_cli.py:127–150` samples the tree before Cargo. The full qualifier separately checks status. |
| RC-90/T83 · .175/.176 | The 800-token case runs CLI and MCP. The escrow module models nine dimensions. | T83 case 3 takes an in-memory snapshot to model a kill. Cases 2–7 do not demonstrate durable settlement by those processes. Trace every charge to the session journal. |
| RC-91/T84 · .177/.178 | `fss-cli/tests/rc_t84*` launches both binaries, checks schema variants, runs cross-intent cases and refusal controls. | A finite intent contract covers selected operations. Future approved effects still need RC-86/87/88. |
| RC-92/T85 · .179/.180 | `fss-cli/src/search_memory_cmd.rs` uses hybrid search. Warnings reach orient, explain and follow. | `fss-daemon/src/live_search.rs` takes supplied batches and can rebuild from its in-memory history. No supervisor feed from committed deltas or durable high-water visible to the next process was identified. |
| RC-93/T86 · .181/.182 | Device-node checks and fixture negotiation have value. | `fss-reference/src/adapter_uvc_v4l2_kernel.rs:549–699` records ioctl names, returns fixed formats, copies requested dimensions, reports immediate readiness and reads bytes. The successful T86 path uses a fixture. The live path cannot establish negotiated format, kernel sequence or capture time this way. |
| RC-94/T87 · .183/.184 | Guard, virtual-time and bounded schedule tests exercise real checks and model cancellation. | Scripted action footprints are not measurements of descriptor leaks or deadline compliance on every adapter. Test those in their owning lanes. |
| RC-95/T88 · .185/.186 | Two digest-pinned trained packages exist. T88 compares SqueezeNet executors on generated crops. | Hashing the YOLOX package does not run a proposal through both models. An ImageNet score needs a defined event mapping, calibration and shared-failure analysis before use. |
| RC-96/T89 · .187/.188 | The loopback transport and direct driver tests exercise library code. | `fss-daemon/src/remote_agent.rs:1124–1216` has a deterministic dispatcher. T89 compares the same dispatcher on both sides. The standalone daemon has no matching service entry or Tuya manifest branch. |
| RC-97/T90 · .189/.190 | Asset conversion and a callable forecast helper exist. | No production call to `evaluate_live_twin_tick` was found. `fss-daemon/src/twin_handoff.rs:206–276` consumes a supplied camera and simulated work, with a fixed 1,200–3,400 ms interval. |
| RC-98/T91 · .191/.192 | Main10 paths exist in `fss-daemon/src/sensor_network/hevc_decode.rs` and `fss-reference/src/ingest/recorded_decode/h265.rs`. | `fss-cli/src/capabilities_witness.rs:57–79` discards 13 symbol references. An e-process symbol cannot prove SqueezeNet reached fusion. The CLI supplies no promotion receipt. Keep `qualified=[]`. |
| RC-99/T92 · .193/.194 | The policy checker finds several planted omissions. | `scripts/sheaf_audit.py` falls back to a fixed intent list and compares an untyped union of features. `fss-qual-sim/src/composition_interference.rs:511–562` times a guard amid simulated tick costs. The simultaneous controllers remain unmeasured. |
| RC-100/T93 · .195/.196 | Join and bitmap kernels have finite differential tests. | The reference query wrapper has no identified installed caller. T93 divides intermediate tuples by trie seeks. That ratio measures neither allocations saved nor elapsed speedup on the same workload. |
| RC-101/T94 · .197/.198 | A probe selector and a small optimum oracle exist. | The test floor is 5,000 basis points. It misses the promised bound and a false certificate. No installed planner consumer was found. |
| RC-102/T95 · .199/.200 | The nominal loss and CVaR agree on the two-world example. | The transport loss is wrong and a causal separator is missing. No live alert decision was shown to use either helper. |
| RC-103/T96 · .201/.202 | Slab reuse, masking and in-memory repair have unit coverage. | `fss-tensor/src/slab_ring.rs:304–311` reports a literal zero allocations. `fss-object/src/lrc_tier.rs:270` uses Vandermonde parity for its global path. No call there to the archive's RaptorQ decoder or measured end-to-end allocation count was found. |

Two positive controls matter. The supervisor actually starts observer and standing-alert
components (`fss-daemon/src/supervisor.rs`) and handles privacy in `supervisor_privacy.rs`.
The manifest and its parser select `rtsp`, `rtsp_hevc`, `tutk`, `unifi_protect`, `onvif_http`
and `synthetic`. A selectable mode still needs exact tuple, rights, health and continuity proof.
Admission, source streaming, retained evidence, decision quality and a verified effect are
separate outcomes.

### Five small controls to keep

The first two controls use disposable test fixtures outside the checkout. The last three call
the frozen Rust modules directly. All five have an independent expected result.

1. In the T82 clean repository fixture, copy README to an untracked `UNLISTED.md`.
   `git status --porcelain` shows the file. The standalone `--require-git-clean` check still
   returns `clean_tree=true` and the same manifest root. Require refusal both before building
   and at publication. A failure in the enclosing qualifier is useful independent protection.
2. In the T92 fixture, exchange the implemented affine escrow ID and partial camera-pose ID.
   Leave counts and the ID union unchanged. `scripts/sheaf_audit.py --json` reports zero
   obstructions. Require an error naming both tier changes even if the public digest is refreshed.
   This result is specific to this checker.
3. In `fss-reference/src/voi_submodular.rs`, use one partition of capacity three, independent
   atoms a, b, c with (tokens, value) of (6,73), (5,60), (5,60), and a 10-token ceiling.
   Other costs are zero. The selector takes a, while b+c fits and scores 120. The returned
   10,000 bp guarantee exceeds the achieved 6,083 bp and even the promised 1−1/e floor fails.
   Budgets 6, 11 and 16 give the exact optima 73, 133 and 193. Require a valid bound for the
   actual constraint family or explicit lack of a certificate.
4. In `dro_scm_guard.rs`, use probabilities (0.98,0.02), losses (0,1000), distance 0.5,
   radius 0.05. Move at most 0.10 mass. Worst expected loss is 120. The module returns 1,000,
   nominal 20 and CVaR at 95% of 400. At radius 0.0001 it reports 1,000 instead of 20.2.
   Zero and saturation agree. Check the scale of the radius term at lines 211–216. T95 only
   requires at least 100 for the 120 case. Compare exact values and the resulting action class.
5. In the same module, use hidden U, observed M, X and Y with U→M→X→Y and U→Y.
   `check_backdoor_identifiability("X","Y")` returns an empty adjustment set. X←M←U→Y remains
   open. M blocks it. Independently verify every returned set or abstain. This is a library
   finding, with no demonstrated effect on a running site's alerts.

### Retest after the concurrent repairs

All five original controls improved by `39e2b3551`. The untracked file was rejected after
`cc9c12543`, both tier differences were reported after `f424da7ec`, the two-point loss was
120 and M was selected after `939b8e340`, and the original packing earned 120 after
`6b3283d9b`. I checked the new Rust modules directly with the same compiled core dependency.
These changes resolve specific examples. Two small extensions still change the decision.

* **A third possible world (RC-107/T100).** Use A, B and C with (mass, position, loss)
  of (.98, .2, 0), (.01, 0, 40) and (.01, .7, 70). At radius .343, sending .49 of the
  total mass from A to each of B and C costs .49 × (.2 + .5) = .343. The result has loss
  55. No feasible redistribution can do better. At a cost of 100 per unit distance, the
  maximum residual losses by origin are 20, 40 and 70. Adding back the cost budget gives
  100 × .343 + .98 × 20 + .01 × 40 + .01 × 70 = 55. The helper reports 60.88 and recommends
  a probe at a ceiling of 56, tail limit 500 and no failed hard clamp. It misses the crossing
  between two **destinations** as seen from A. Use a per-origin upper concave hull of
  (distance, loss), then merge the marginal gains in decreasing order, allowing a fractional
  last step. Independently enumerate all row crossings on small supports. Require the actual
  flow, row sums, price and matching upper bound before rounding.
* **One more alternative (RC-108/T101).** Pad the 10-token case with distinct (10,1)
  alternatives in the same partition. Each takes the entire allowance, so the optimum stays
  120. With 29 fillers the selector gets 120. With 30 it gets 73. Pair seeding stops above
  32 candidates. The revised certificate of 4,055 bp in the latter case is conservative,
  but the stated performance target remains unmet. At the separate **256-input** ceiling,
  submit 256 clamped probes and one permitted probe worth 73. Put it last, then first. The
  outcomes are `AllRemainingClamped` with zero value and `Complete` with 73, both at 10,000 bp.
  Reject unsupported sizes before selection. Within bounds require proof that the choice
  fits, a valid upper bound and a separately reported shortfall. A correct bound does not
  establish that the selected action was good enough.

**Second retest at `9c0dd062a`.** The exact transport solver now obtains 55 and chooses
the robust action on the three-world example. It also matches the independently computed
values at radii 0, .196, .49 and .497. At this revision the public configuration still
documents 0–10,000 bp yet accepts 10,001 and the maximum unsigned 64-bit radius and can
return a certified robust action on benign worlds. Include the domain check in RC-T100.

The 33-candidate padding case now earns 120 and all 257-candidate orders tested refuse.
Move the boundary once more. Keep the two (cost 5, value 60) items and give each alternative
cost 6 and value 73. At capacity 10 the optimum is still 120. With 22 alternatives the
selector earns 120. With 23 it earns 73, even if the alternatives have one common source.
The union of the two top-24 lists misses the pair. The 122 upper bound and 5,983 bp
certificate are conservative for that instance. They expose a selection shortfall.
Separately, offer one allowed item worth 73 with zero cost on all four axes and give it a
zero budget. Abstaining is a defensible policy. Reporting zero as a mathematical upper
bound needs a constraint excluding that item. RC-T101 should check the feasible set,
certificate and chosen set independently.

**Third retest, 08:10 UTC.** I repeated the same controls against the revised modules.
The SHA-256 prefixes before and after the run were `af25750f35a2` for
[transport](../crates/fss-reference/src/dro_scm_guard.rs) and `30bb93645e68` for
[probe selection](../crates/fss-reference/src/voi_submodular.rs). Radii 10,001 and
2⁶⁴−1 now produce an uncertified `Probe`, and the three-world value remains 55. The
22–26 alternative cases all earn 120 with and without shared sources. Both orders at
257 refuse. With a zero ceiling the free probe now gets no upper bound. Raising the
ceiling to one admits value 73. These examples no longer refute those implementations.
They give no evidence that a running camera changes its choice. Repeat the independent
small-support and subset oracles on the **same build** as the decision, then compare its
chosen action and price with what the daemon actually did.

### A passing script can identify the wrong evidence

RC-110/T103 own the following controls. Preserve the successfully executed assertions, then
test selection independently before attributing them to a revision.

| Runner at intake | Change just one input | Observed outcome |
|---|---|---|
| T43, field denial | In a minimal fixture run the four smoke and five corpus-control tests. Repeat with the first module absent. | The second log contains an import error, followed by five passes. Both receipts report pass. The shell group used only the last return code. T57 and T76 use the same pattern. |
| T65, standing history | Pin the newer package and supply `3c6e6719027f42612f8b1cc9eebbf7e2a452ffa2`. Neither the runner nor its test exists there. | Two tests passed and the receipt named the supplied historical commit. |
| T66, native backup | Supply `this-is-not-a-revision-42` in the Git-free export with the package pinned. Compare the suites with `--list`. | Exit 0. Two Python tests ran. The three advertised Rust targets did not run in this invocation. |

At intake T43, T52, T55, T57, T65, T67 and T72–78 resolved the Git label after running in the
invoking checkout. This is a shared code pattern across 13 scripts. The row for T65 shows an
observed misattribution. Resolve the immutable source **before** execution. Bind the driver,
selected fixtures, binaries and toolchain, compare expected and observed case sets per stage,
and refuse stale output directories. Use the selected-source approach in
[`rc_contract.py`](../scripts/e2e/rc_contract.py) as a starting point. Independent verification
must still check what each named test observed.

**Retest at `44508e9ca`.** The common guard covers those 13 scripts and T66. Its six unit
cases passed in a clean environment. T65 refused the historical ref and the mismatched
Git-bound executable. T66 rejected the nonexistent revision. But T65 still recorded a pass
for `5ddb40f36` when I supplied the three explicitly unbound diagnostic executables from
the earlier debug install. Both standing-history tests really ran. The guard rejects a
contradictory Git SHA where available. A missing SHA leaves a different question unanswered.
Require a positive binding for each actual executable, including MCP, or label the whole
result diagnostic. For an archive verify its manifest against the selected tree. Require a
separate check that the expected cases ran and measured the counters attributed to them.

**Two further controls.** At `9c0dd062a` the updated T65 guard rejected a Git build naming
`4d1162089`. The archive build from the same older tree passed in 1,154 ms with the newer
source label. At `d6bdfdad4` I changed just the explicitly selected MCP executable from the
archive copy (SHA-256 begins `71dcfcb5`) to the other package (`32251d58`). The guard recorded
the changed digest and passed in 1,442 ms. With all three binary environment variables unset
and the old debug target selected by `CARGO_TARGET_DIR`, the tests again passed in 2,234 ms.
This time the success record omitted binary digests altogether. A digest records the bytes
encountered. RC-T103 must also establish which source produced them.

**Retest at `344ca3e94`.** After `9b3a6941c`, the [guard](../scripts/e2e/rc_runner_guard.py)
refused all four old selections with exit 2. These were the earlier clean archive,
the unbound debug install, the archive with another package's MCP, and fallback discovery
from the old debug target. The archive manifest differed and the old MCP could not supply
the requested build provenance. All eight guard tests passed. Requiring both identities
prevents those false passes. A count of passing tests alone still cannot identify a
missing required case or show that the running daemon used the claimed feature.

**A mismatch inside the release package (RC-117/T106).** On a moving checkout the command
succeeded with 56,231 archived bytes for `voi_submodular.rs` and 57,612 in the manifest.
The compressor had already consumed the file when the manifest builder reopened it. A private
two-member test reproduced success on three independent changes to length, same-length content
and execute permission. [The packager](../scripts/release_artifacts.py) now reads the finished
PAX stream in order, compares every member with the proposed manifest and refuses before
publishing the source checksums, manifest, qualification or provenance on disagreement.
The [test](../tests/test_release_artifacts.py) also changes the member list. All four mismatches
refused. The unchanged fixture and the full 15-test suite passed (342.760 s) with identical
checkout, tracked-name and diff digests at both ends. The platform fixtures cover x86-64
Linux, ARM64 Linux and x86-64 Windows. A failed attempt can leave intermediate files in its
private output directory. The larger claim of an immutable build from the selected revision
still belongs to RC-89/T82.

### What the automated checks established

I used a Git archive of `4d1162089` on Linux x86-64 with the pinned `nightly-2026-12-07`,
the locked offline dependencies, no incremental compilation and debug symbols disabled.
To reproduce the test selection run
`cargo test --locked --offline --workspace --all-targets --no-fail-fast -- --test-threads=6`
in a fresh export with a separate target directory. This includes example targets and
excludes doctests. The initial compilation took 45 min 34 s. The resulting 1,413 test
summaries included 1,383 successes and **30 failing targets**. Their individual tests
totalled **20,606 passed, 66 failed, 72 ignored**. The local log digest was
`sha256:a573df85545e63474c23b62d14988cd144688d98de8735c74ce91cc30b608cd7`.
Do not treat those totals as a coverage percentage or a statement about a later build.

| Failing targets at intake | What reproduced and where to look next |
|---|---|
| 7 CLI | Both doctor contracts failed, as did JPEG planning, zone accounting, optical policy refusal, T19 readback and concurrent MCP latency. Repeat the actual installed command in addition to testing a parser. |
| 2 core | The build-receipt bridge passed in Git. The stage bridge still failed there. RC-116 now proves that missing and mismatched build receipts refuse before any inventory appears, then uses a matching design fixture for the positive arm. |
| 4 daemon | Migrated notification veto, observer clocks and T19 outcomes failed. The separate T89 loopback failure reported an unexpected end of the record header. Retain it independently until repeat runs distinguish timing from a reproducible fault. |
| 3 pack | Two fault suites expected later checks to win. The publication test assumed physically retained bytes could be appended after a permanent tombstone. RC-118 preserves the earlier integrity check and the tombstone. |
| 2 projection store | The small scale contract and the million-commit benchmark exceeded timing thresholds. See the optimized trials below. |
| 3 qualification simulator | The FSS-235 transcript and both FSS-242 contracts initially failed. RC-120 now derives its operation inventory from actual comparisons. |
| 9 reference | Library publication pins, recorded decode, doctor, incremental recovery, transport stream, ONVIF metadata, movie selection, RTP continuity and direct archive preflight. The table below separates changed semantics from stale fixtures. |

`cargo check --locked --offline --workspace --all-targets` passed in 15 min 22 s.
The corresponding Clippy run with `--keep-going -- -D warnings` reported 341 diagnostics
across 60 targets. Formatting differed on 631 paths on the same Rust sources.
RC-105/T98 require all three checks independently. Do not drop targets, run only the
passing modules or count an ignored test as a pass.

The [qualification entrypoint](../scripts/qualify.sh) made a different distinction.
The checkout changed during policy verification. The manifest audit found the new
`scripts/e2e/rc_t44_contract.sh` and the initial Git binding was lost. In the unchanged
archive, the Rust lane reached the release artifact tests and failed where they needed
the Git inventory. The ten agent steps passed there, including the CLI rehearsal that
had failed in the earlier review. Their receipt
`sha256:bcd7e1199af525d4ffc099e9bf6c2c2431f30d3ef1de834493ce5e7d759ee224`
names `git:unknown00000000`. Those steps omit the failing T19 and T22 paths. Passing
them does not qualify even the agent lane for this revision.

### What changed in the focused reruns

Each count here belongs to the named test selection. These overlapping reruns do not
add to the original workspace totals. Keep the same error identity, custody obligations
and work ceiling in every reproduction.

| Owner | Reproduction and result |
|---|---|
| RC-111 | `package_zones_cli_contract` and `package_zones_contract` passed 1 and 21 cases. Across fourteen frames with two diagnostics and 28 findings, preview and cold reads each pay 112 assessments and four trace reads. Retention pays 168 and six. The reader rejected a single pass, zero work, missing trace work, an omitted counter and an incorrect digest claim. |
| RC-113/114 | `native_capture_plan_api` passed five cases, plus 30 JPEG tests. An explicit zero is a selected sender. Auto remains unresolved. `watch_stream_entry_cli` and `watch_stream_health_cli` passed eight and six cases. An unknown policy and a recognized policy in an unsupported streaming mode both refuse before creating a site, with different reasons. |
| RC-118 | All 32 cases across the three pack suites, compaction and tombstone recovery passed. The same object kind and digest remain retired across both reopens. Existing bytes under a seal do not confer permission to publish. |
| RC-121/122 | Ten receipt, eight MPEG-TS and nine incremental recovery cases passed. Modified retained bytes must yield `ERR-DECODE-CUSTODY-MISMATCH-001` with zero decode work. A discontinuity can precede an attributed lost segment. Full-frame detector exhaustion stays visible alongside the bounded 144-segment recovery control. |
| RC-T108/T110 | All 20 ONVIF custody cases passed. Final empty-file probes cost an attempt even at zero bytes. The exact fixture used 4,110 bytes and six attempts. Each of eight one-unit reductions refused. All 23 RTP tests and 22 required [E2E steps](../scripts/e2e/cap_ingest_rtp_continuity.sh) passed. The lost end fragment left two contributing packets discarded and no certified first window. |
| RC-123/T109 | The [movie budget test](../crates/fss-reference/tests/retained_movie_selection_contract/immutable.rs) now measures payload attempts and distinct custody keys. With an existing import, MP4 used 43,555 bytes, 28 attempts and 29 keys. Matroska used 48,214 bytes, 30 attempts and 30 keys. Two selections used 41 and 44 attempts with the same respective key sets. The larger count sets the minimum object ceiling. Opening the import inside the CLI adds work. |
| RC-T111 | Replaying the earlier selection policy reproduced the bound publication. Restoring the earlier single conditional branch also reproduced the other old pin. Both seals stayed fixed. The new [pins](../crates/fss-reference/src/situation_guard_tests.rs) check the separate world scopes and verified receipts. The publication, selection and orientation filters passed 175 cases. |
| RC-T112 | A current-thread runtime may have an on-demand blocking pool. Explicitly testing a zero ceiling recovered the missing-pool preflight refusal, unused permit and zero I/O. The local dispatch fixture passed 45 cases with two ignored. No production check was changed. |

For a process-level check on RC-123, import the two fixtures `indexed_avc.mp4` and
`hevc_av.mkv` from `crates/fss-container/tests/fixtures` with chunk sizes 256, 1,024
and 65,536. Run `fss-file select-movie` on ticks [400, 800) and [400000000, 600000000)
respectively. For the middle chunk size the CLI reported 52,402 bytes, 52 attempts and
39 custody keys for MP4, and 57,958 bytes, 54 attempts and 40 keys for Matroska.
All six exact replays matched byte for byte. Reducing either ceiling by one produced
exit 1, `ERR-BUDGET-EXHAUSTED-001`, no selection or manifest and an unchanged site in
all twelve trials. The old CLI also repeated these six reads because opening the import
cost enough extra attempts. The failure was visible in the already-open library case.

**Why a serial replay gave the wrong impression (RC-T119).** Three HTTP import cases failed
in the `b97cb7055` workspace run. The same test executable, SHA-256
`6b0570f2758de65e2cc12b8ee9ff75162fef62eb93c22d38e28d9aa21c95dd5a`, passed eight
serial runs and eight with 17 threads. Seven of eight runs with six threads failed. A shorter
private temporary directory alone did not resolve it.

The [fixture](../crates/fss-reference/tests/http_wire_replay/import.rs) removed its
source directory before it released the cleanup guard. A second case could reserve that
same path for its deployment and lose it when the old guard ran. A one-thread assertion
reproduced the early release. The test now withdraws the source under its own reserved
parent. It checks the source is gone, allocates a second site, verifies the duplicate frames
and uses the second site again after the first fixture drops. The same 24-run comparison
passed all 408 individual tests without changing import, deadlines or the scheduler.
This explains a test collision. It gives no assurance about simultaneous field recorders.

### What can actually leave the site

**One incident, two clocks (RC-25/T18).** Three camera frames reached the same receive
tick. Treating the host tick as the media timestamp made distinct presentations look
like duplicates. The [privacy seal](../crates/fss-reference/src/ingest/privacy_mask/enforce.rs)
now binds the generation, presentation time and host receive time separately. Media
time orders the pre-roll. The host clock still controls capture receipts, deadlines and
delivery. Reconnecting can restart presentation time without granting a new send budget.

The [supervisor check](../scripts/e2e/rc_t18_contract.sh) compared ordered source digests
at the receiving side, exercised revocation and checked all 16 stages across six tests.
In the working-tree trial the slow camera dropped four queued frames. The fast camera
delivered all three distinct frames. The isolation stage recorded 9,216 peak bytes,
3.3 s delivery age and zero leaked obligations. The transcript digest was
`sha256:3e4dd2586422464f4dd4a560ef3908a40cb768a722c599b9259307dd2922c183`.
The two-camera test is synthetic. Its counters are local checks of ordering and
backpressure, with no field or live-display latency credit.

**A report about another event can veto a notification (RC-115/T105).** The producer
contracted supporting cameras into a cluster. The independent health report named their
original circuit. Testing only for equal strings missed the veto. The
[history reader](../crates/fss-daemon/src/storage/notification_authority/history.rs)
now verifies the original explanation and its dependencies within the existing read
budget. It checks the producing revision, continued support, sensor scope and site
before resolving historical domains. A current manifest cannot stand in for the old one.

In the [migrated-site trial](../crates/fss-daemon/tests/migrated_native_deployment_contract/notifications.rs)
an unrelated report invalidated the old preview but allowed a fresh one. A matching
report blocked both. Changing the circuit in the new manifest and reopening cold did
not remove the block. Restoring the wrong sensor also failed. Restoring the original
sensor permitted a new preview. A damaged topology, a missing explanation and a
tombstoned topology with intact bytes each independently blocked new and previously
prepared work. No refused branch entered the delivery closure. The 12 migrated cases,
21 notification tests, 22 live-evidence tests and ten explanation checks passed locally.
Keep this authorization result separate from proof that an endpoint received anything.

### Installation and incident replay

**Working on the tested Linux host.** The debug install used `c42828b49`, whose only difference
from `4d1162089` is the integrity manifest. The package contained three distinct executables plus
46 hard-linked companion names. The independent install test ran both dispatch forms per
companion under a restricted PATH. This tests help routing. The schema reader additionally
verified 216 schemas, 3,612 references, three frozen bases, a valid reply, a refusal and six
altered inputs. Stdio MCP advertised all 14 registered operations, including doctor.

With the executables explicitly pinned, 26 Python cases passed across T65/66/72/77/78/82/92.
These cover standing uncertainty, V2 backup and restore, schema portability, cumulative grants,
following and policy controls. The README loopback quickstart produced the requested 160×128
registration, an initialized layout and a healthy doctor. Streaming, decoding, retention,
observation and verification remained unknown. `status`, the event query and compact orientation
ran. A synthetic daemon tick drained 11 regions with no outstanding tasks or leaked obligations.
Changing the manifest adapter to `uvc` or `tuya` independently returned
`ERR-DAEMON-MANIFEST-INVALID-001` before supervision.

**The public story needs a new proof.** Replay the three retained inputs in
[`website/scripts/night-digest.py`](../website/scripts/night-digest.py) in a fresh
`site:juniper-house` deployment, in published order. Use the tracked MP4s directly and the
delivery-dropout MKV. Run installed `fss-file import`, preview `fss-event watch`, approve only
the first motion proposal for each MP4 and retain only the MKV coverage. No model, external
notification, device or operator action is needed. Compare with the
[published capture](../website/public/watch/night-digest/replay.json).

| Observation | Result | What remains uncertain |
|---|---|---|
| Import and select | All three import receipts and the dropout movie selection matched byte for byte. Watch decoded 64, 48 and 64 frames. | File replay does not measure live continuity. |
| Watch | 3, 20 and 5 candidates yielded 1, 0 and 1 publications. Both motion event IDs matched. No alert, effect or certified absence. | Every coverage record added `presentation_confirmation_checked`. Coverage identities, approvals and the subsequent authority root changed. |
| Morning | Brief succeeded. Full Pulse now succeeds with 283 charged view tokens. The historical script requires exit 5. Doctor returned attention for nine unreferenced objects. | The stored story is historical. The verifier of static showcase files passed with 194 objects, 27 calls and the unbound debug catalog. It did not execute this replay. |
| Compact read | CLI and stdio MCP returned identical JSON bodies. At a fresh empty site Pulse was 1,433 bytes and Brief 2,516. Both hydrated successfully. | The replay produced successful bodies of 6,491 and 8,256 bytes, beyond the 1,536 and 4,096 caps in the [schema](../schemas/agent_response_compact_envelope.v1.json). |

Compact Pulse retained 27 gap entries, a protected world and the single-sensor warning.
The handle explicitly says `resnapshot_required / projection_exceeds_input_bound`. Passing
the object back anyway yields a 4,096-byte argument refusal on CLI and invalid parameters on
MCP. `compact_replay.rs:60–93` changes the hydration offer. It does not enforce the output
profile. The independent `compact_wire_client.rs:709` records length. RC-80/T73 must distinguish
semantic admission, serialized view size, caller input size and subsequent hydration price.
Never shorten a gap list or suppress an obligation to make the success case fit.

### What a visitor could actually get

At 11:43 UTC on December 22, the [public demo](https://franken-surveillance.com/#status)
disclosed that the scene was staged and the software unqualified. The status section still
described 27 graph algorithms as certified. The HTML had no `#night-digest`. The
[public inventory](https://franken-surveillance.com/capabilities.json) returned 404 with an
HTML body. The README now points to a clip and report in the repository. Those relative
links do not require the old incident page. [GitHub Releases](https://github.com/Dicklesworthstone/franken_surveillance_system/releases)
listed no releases. This is a dated sample of those channels. I could not identify the
deployed commit from the response.

| Check | Public response | Local static export of `b97cb7055` |
|---|---|---|
| Home | 200, 412,972 bytes, SHA-256 `29485fc4f424fbfbd267653316dd3bf2e51d458be0114fcf39f1c51e4a52e149` | 844,149 bytes on this build, with the night digest and 36 of 36 algorithms marked implemented pending qualification |
| Inventory | 404, 27,820 bytes | [6,684-byte JSON](../website/public/capabilities.json), SHA-256 `91ce2698c898e7809206df7ea704415a3b2f55919b08c23819bd130e9776fdb8` |

The local counts agree with the [graph registry](../architecture/graph_algorithms.json).
All four capability arrays match the separately installed archive CLI in order. They report
79 implemented, two partial, five unavailable and **zero qualified**. The grammar has 70
verbs in 15 domains, with 36 in process, 32 delegated and two hybrid. The tracked snapshot
has `unbound_diagnostic_only` provenance. Matching inventory contents cannot bind it to a
build or turn a library symbol into an installed service.

For RC-61/T54, build `website/` from a fresh archive. The offline lockfile install lacked
`workerd` here. I used a private copy of installed dependencies after checking all 15 direct
versions. `bun run build` checked five films and 3,660 frames. The four hero tests and
76 script tests passed. With local Wrangler and Chrome, three of 17 standalone exhibits
read the dimensions of an image before it had loaded. The full browser check stopped at
the delivery still.

RC-T117 waits for the same visible image to finish loading and decode. An intermediate
check passed the full browser run but failed five delayed loads. After that fix, all
seven substituted images of the right size still passed. The [revised check](../website/scripts/check-evidence-read-browser.mjs)
compares the original browser responses with the tracked bytes. It also checks the URL,
attachment, JPEG media type and dimensions.

| Control applied separately to seven images | Observed |
|---|---|
| Delay the real image 750 ms | Seven passed |
| Supply the 960×960 doorbell JPEG | Seven failed on dimensions |
| Supply three undecodable bytes, then test HTTP 404 separately | Fourteen failed on decode |
| Return the 640×360 after-hours still only on the first request | Seven failed on byte mismatch |

The images come from the night digest, private export, inference budget and evidence reader.
The revised `check-site.mjs` passed 38 groups including all 17 exhibits, the expected retired
routes and 1,440, 768, 390 and 320 pixel widths. This establishes that a visitor can operate
that local export. Only a fresh native replay can establish that the current programs
generated its numbers. No site was published.

### Does the new page reproduce the incident?

At `1fe88ff5e` the local [website](../website/README.md) had changed. It
served four watch directories. Sixteen earlier exhibits remained in the
repository. The 38 groups above belong to the earlier page. The new export
passed 76 script tests, seven hero tests and 24 browser checks at 1,440, 768,
390 and 320 pixels. The home page, inventory and a sampled script and style
sheet matched the built bytes. A missing static script returned 404 with an
hour of caching. The public home and inventory both returned 403 from the
review host at 15:49 UTC. Those responses identify no deployed revision.

**The browser and the recorder answer different questions.** I followed the
[documented experiment](../website/README.md#reproduce-the-edited-two-camera-fusion-excerpt)
twice with the `b05dd4e36` optimized installation. The same two edited camera
clips gave the same scores, one supporting group, and a recommendation to
request operator confirmation. Removing the group changed that decision to
silent retention. Neither answer granted permission to notify.

| Check | Result |
|---|---|
| Compare two fresh summaries and their full reports | Both pairs byte-identical. |
| Compare a fresh summary with the recording | Seven fields differed, including the two evidence identifiers and the report digest. |
| Run the [relay comparison](../scripts/check_residential_relay.py) against the recording | Stopped on the held event before starting the listener. |
| Feed the same checker a separate, freshly reproduced pair | Held branch refused with no request. Acceptance and lost acknowledgement each produced one POST. Neither retry produced another. |

The [RGB model](../crates/fss-reference/src/ingest/rgb_inference.rs) includes
implementation bytes in its identity. Those bytes changed even though the
YOLOX package hash, fixture bytes and decision were unchanged. The fresh
comparison used an isolated fixture. The historical files stayed intact and
the original mismatch remains visible. I reopened all 20 referenced objects
in each result, compared step by step with the listener and matched body bytes
and idempotency keys. The two sent branches ended in `adapter_accepted` and
`indeterminate`. Neither outcome is a verified human delivery.

**Control with the original generation.** I built the five release tools at
`5b9df94c0a429ddca283350df3d8478066303075` using its pinned August 31
nightly. The two checker scripts and recorded summaries still matched their
counterparts at `b45f65860`. With those tools `cmp` and a recursive directory
comparison both passed. The fusion summary again hashed to
`26ccb9d4ecf0f711a1d68e3134084a8a162107b35b5601d55d1764983e4833d7`.
The `b05dd4e36` experiment produced `325643a2…` on both runs.

The historical relay checker also exited zero. All 20 linked objects verified.
An additional byte comparison of the two relay indexes **failed**. Only
three of the twenty objects matched across runs. The indexes differed in
16 object references and two request body hashes. Each listener captures
fresh timings and the plan uses the loopback endpoint assigned for that run.
Within each run the two POST bodies and idempotency keys matched, the held
event stayed held and neither outcome caused a second send. Preserve each
relay transcript with its own observations. The fusion digest is a valid
cross-run comparison for this pinned generation.

### What an installed command costs

I also exported `4d1162089` with `git archive` and used the release profile of
[`package_cli.py`](../scripts/package_cli.py) with `--require-clean`. Admission and the
installed CLI checks passed. The executable was
`sha256:e590214c0ab1ff5830cb12afa009845e53ebc9babdacbb5f2e95e3c2f860bace`.
The effective manifest root was
`sha256:02b4d3f80a37af729c0294023776ab263f2f1d3fe49af6c0f0277fd6c7526480`
with 9,953 entries. This is a manifest-bound archive build. The earlier build in the
shared checkout started at `4d1162089`, finished at `6add78651` and still named the starting
revision. That shows why admission alone was insufficient. It does not identify which inputs
the compiler actually consumed in that run.

For the archive install I repeated the incident above. Start one fresh process per command
with `--root deployment --json`, capture stdout and stderr and include process launch in
elapsed time. Discard one warm-up round. Shuffle the five calls each round with Python
`Random(2222)`. The table gives 31 measured rounds with nearest-rank p95 (the 30th ordered
sample). All 155 calls exited zero. Each command had a single stdout digest over those rounds.

| Installed `fss` command | Median ms | p95 ms | Stdout bytes including newline | Reported tokens |
|---|---:|---:|---:|---:|
| `orient --view pulse` | 10.973 | 11.752 | 47,455 | 283 |
| `orient --view pulse --compact` | 11.358 | 12.186 | 6,492 | Unreported at this path |
| `orient --view brief` | 12.113 | 13.052 | 75,420 | 1,593 |
| `query --target events` | 41.582 | 68.380 | 32,813 | 1,537 |
| `status` | 51.379 | 80.949 | 4,969 | Unreported at this path |

This is a tiny local history on a shared Linux host. The 283-token semantic view can still
cost a client 47,455 bytes before any hydration. Even the compact reply here is more than
four times the proposed 1,536-byte allowance. Neither sample establishes SLO-AGENT-001.

**An actual model pass.** In that same archive install, optimized CPU package detection on
the 64 after-hours frames produced 72 uncalibrated person proposals in 9.46 s at 213% CPU
and 204,064 KiB peak RSS. The reader reported 564 attempts and 5,857,604 payload bytes,
with no deployment mutation. Multiple boxes can refer to the same person. There is no
person count, precision or recall estimate here. On the earlier shared build the four-frame
scalar and optimized runs agreed on scores and boxes and took 19.71 and 1.12 s respectively.
Their execution identities differed. The 64-frame scalar read refused at 63.97 s with
`ERR-RETAINED-READ-DEADLINE-001`. The optimized result matched the archive run. No
scalar agreement is claimed for the remaining frames.

### Recovering the incident without the original conversation

I took a local backup of that deployment using the installed debug package. At sequence 14,
`backup plan` reported 728 files in `reference-core-local-v1`. I created the bundle, verified
it in a new process and restored it at a fresh path. A file-by-file digest inventory of the
source, including local bookkeeping, was unchanged. A different nonzero manifest pin failed
with `ERR-BACKUP-PIN-001` and no destination. On the restored core site I opened a 10,000-token
session, read Brief and published a handoff. Repeating the backup with the agent history selected
`reference-local-with-agent-v1` and 748 files.

| Read | Authority sequence | Independent check |
|---|---|---|
| Recorded incident | 14 | Two event manifest handles, starting `8dc5a917` and `7cde2492`. Both events are indeterminate. |
| First restore | 15 | Same two digests. One restore fence. Fresh session supported. No alert activation or implied reconciliation. |
| Second restore | 16 | Same two digests. `fss-backup agent-inspect` found one session, one workspace revision and two publications. Historical only, authority denied. |

The handoff resumed on the issuing site. On the restored copy, resume and a fresh session open
returned exit 5, `ERR-AGENT-SESSION-STORE-INVALID-001`, with an explicit historical-only reason.
This is the [documented fence](deployment_backup.md). Preserve it. A useful next step for the
successor is an independently authorized **new** workspace that can cite the historical record
while rechecking rights, outstanding spend and uncertain effects. Do not activate copied grants.
This trial involved separate processes on one host with the source still on disk. It tests
neither physical host loss nor provider recovery.

**The emitted next command failed.** On both local profiles and the quickstart V2 site, taking
the literal `approve_command` from `fss backup plan --root SITE --allow-originals --json` led
to exit 2, `ERR-CLI-MALFORMED-VALUE-001`. The formatter appended `--approve` to `plan`.
The successful invocation was `fss backup create --root SITE --bundle NEW --allow-originals
--approve PIN --json`, with an explicitly chosen fresh path and the independently retained
manifest digest. The test in `unified_cli_grammar_contract.rs:663–692` checked only that the
command contained the pin. A missing destination must be reported to the operator before
offering an executable approval. Never invent a path or expand original-media access.

**Retest after `478473447` (RC-109/T102).** Supplying a destination to `backup plan`
now produces a `backup create` proposal. A bare plan reports the missing argument.
[Three process cases](../tests/test_rc_t66_native_v2_backup.py) ran 44 child processes
in 41.504 s with 633,763 output bytes. The debug executable was
`sha256:5b18ab30f19e5bfe7ce38a82ebd75a932cdf0a7cb5eabdbd5d8d7cd27c079db5`.
The same after-hours event (`7cde2492…`) survived the core and historical-agent
profiles with 305 and 325 files respectively. Their restored fences were 6 and 7.
The copied session conveyed no authority. The empty native quickstart also round-tripped.
In a separate three-recording trial with sibling programs and again with only the
multicall executable, the approved copy and restore preserved all 27 gaps and advanced
the incident fence from 14 to 15 to 16. Neither experiment covered a populated native
control journal. Keep the [profile rules](deployment_backup.md) visible before a move.

### Can the daemon open the site an operator actually created?

**Two healthy commands can describe different deployments.** On the clean `b97cb7055` debug
install, I commissioned `--root ./lab-site` in directory A. The manifest stored the literal
relative path. From empty directory B I launched the daemon with the absolute manifest
and no root override. The daemon exited zero with sequence 3, one gap and zero outstanding
work. The entire original inventory in A was unchanged. There were 28 new entries in B,
including a second `LAYOUT`. Status exited zero on each root. Backing up A could therefore
preserve a pristine site and omit all activity.

RC-124/T113 resolve the existing ancestors of the intended destination before publication.
The [replay](../scripts/e2e/rc_site.py) requires the same sequence advance on A and **zero**
files in B. With the patch, A moved from sequence 0 to 3 with one explicit coverage gap
and no operations. The replay also parsed the generated service arguments and all four
printed hints with punctuation, a space and Unicode in the path. This caught an illegal
double hyphen in a launchd XML comment at line 7. The repaired property list parses.
Neither system service was installed or started.

There is a separate pathname limit. On this host a 107-byte control socket path worked.
At 108 and 109 bytes the old quickstart reported success and daemon startup failed with
`ERR-IPC-WIRE-CORRUPT-001`. The [new test](../crates/fss-cli/tests/quickstart_layout_tests.rs)
uses the host's native pathname constructor. An impossible path now returns exit 2 and
`ERR-CLI-MALFORMED-VALUE-001` before writing the site. See the
[existing site instructions](deployment_backup.md) before moving or reopening old manifests.

### What changes after the first daemon run

**A stopped V2 site can be healthy and impossible to back up.** I repeated this on the
frozen `4d1162089` debug and release builds. Start a fresh `quickstart` with
`--camera-id sensor:fixed --no-model` and a loopback socket bound but never listening.
Use the [T22 disconnected fixture](../scripts/e2e/rc_site.py) twice. After each drain read
`status` and `backup plan --root SITE --allow-originals --json` from new processes. Compare
file inventories immediately before and after each plan. None of the plans changed the site.

| State | Sequence | Doctor | Backup plan |
|---|---:|---|---|
| Before daemon startup | 0 | healthy | Six files, `reference-native-v2` |
| First clean stop | 3 | healthy | Exit 1, `ERR-BACKUP-PROFILE-001`, `populated_subtree` |
| Restart and clean stop | 6 | healthy | Same refusal |

There were no frames, corroborated events, leaked obligations or remaining tasks. The
daemon recorded a coverage gap. Four new nonempty directories appeared. `control-history`
and `notification-outbox` held three files each (267 and 271 bytes). Their `-pins`
directories held five each (514 bytes each). The empty `run` directory is explicitly
allowed. The [V2 inventory](../crates/fss-reference/src/deployment_backup/native_v2.rs)
at lines 398–453 admits none of the four. No real camera, alert or lost acknowledgement
is required to reproduce this failure.

RC-73/T66 need a versioned recovery decision for each of these roots. Prove the writer
locks, committed prefix, pins, ordering, missing-child and torn-tail semantics, then cold
restore their meaning with dispatch fenced. If a root can be rebuilt, demonstrate that from
the retained prefix without the producer. Keep unknown state a refusal. A cut-down bundle
that quietly loses outbox history could leave an operator unable to tell what was sent.

**Why a directory copy is insufficient.** I ran the disconnected trial again with the
`b97cb7055` release build. At each clean stop I made a separate file copy of the new
synthetic site, including both journals and their pins. All relative names and file
hashes matched, 29 files at sequence 3 and 31 at sequence 6. On each copy `fss status`
returned `healthy` for the doctor's verdict and the same ledger anchor. On the original,
`fss-daemon control-history` and `fss-daemon notification-outbox` each returned their
bootstrap head. Both commands refused **both** copies with
`ERR-OP-RECONCILIATION-REQUIRED-001` and a changed physical namespace. The original
remained readable. No writer was started on a copy.

That refusal protects custody. A [journal record](../crates/fss-object/src/effect_journal.rs)
binds its path and the identities of its directory and lock file. The daemon also scopes
the pins to the site, root and contract basis. The [T22 control](../scripts/e2e/rc_site.py)
checks the two independent heads before and after the refused reads, including unchanged
inventories. A real restore must first verify the original owners and preserve verifiable
history under a dispatch fence. Copying the files cannot transfer either live authority.

### Delivery, acknowledgement and the operator's next read

The pinned T22 runner passed build, disconnected-to-streaming, publication cuts, readiness,
clock and loss, permit, and coverage with a lost acknowledgement. The eighth stage,
`witness-to-receipt`, failed. Repeating the ignored case
`authenticated_one_camera_receipt_survives_restart_and_reconciles` in isolation gave the
same generic loopback error. Running [the receiver](../scripts/e2e/rc_standing.py) directly
localized it to the post-delivery Pulse check in `rc_site.py`. The receiver had already
observed the notification.

I separated those steps on a new synthetic loopback site using the installed programs.
The source sent 16 packets. The receiver observed one signed `unknown_presence` notification.
The event was explicitly single-sensor. No corroboration or field accuracy follows.
The receiver matched the event revision, rule, operation identity and permit/request
binding. The event root was present at sequence 7. A separate reader checked these states.

| Observation | What a second operator could recover |
|---|---|
| Drain at 10 | One `adapter_accepted` operation, one unresolved obligation, one `not_observable` gap. Brief on CLI and MCP agreed at that anchor. Full and compact Pulse both refused with exit 5, `ERR-AGENT-CONTEXT-INCOMPLETE-001`. |
| Reopen at 13 | Same operation, obligation, gap and Pulse refusal. No second send observed. Stale page, acknowledgement and handoff failed. A fresh handoff succeeded. |
| Independently verify the matching receipt | The library's `reconcile_notification_verified` changed the effect root. A cold reader rejected the old anchor, saw one verified operation and zero open obligations. Pulse succeeded with 296 tokens. Brief used 763. Both still exposed the gap and refused to certify absence. Backup still refused. |

The clean archive trial's receiver transcript digest was
`sha256:7ca12bf22370df923476c0f1c9f1f5bf682204ccd8d21b9c66394f76d69ae9b4`. Its final receipt
was `sha256:c8ff4b72f69810d040f0916f70e7c2ea97e92dbf895b96942370d6694c4d3a30`. The receiver
uses a fresh identity on each run. These identify one diagnostic run. The last step used a
separate Rust reader against the frozen libraries. It demonstrates a recovery primitive.
It does not turn the failed T22 workflow into a pass or show an installed operator can
perform the reconciliation.

**Why the short read failed.** The default and an explicit 300-token request both refused.
To measure required content only, I asked the library for a larger diagnostic context
with the CLI advisory input. The seven mandatory items cost 212 bytes for the next
affordance, 258 for at-risk evidence, 203 for the gap, 315 for the effect, 123 for the
frame, 221 for the obligation and 199 for the protected world. That is 1,531 **reference**
bytes, charged as ⌈1,531/4⌉ = 383 tokens against the 300 maximum in AVIEW-001. These are
different from serialized response bytes. A separate T19 failure occurred at the Pulse
follow after sequence 6, before the lower-rights comparison. Keep it as an independent
regression until the rights checks themselves run. After the selector change below,
the T19 CLI/MCP comparison and main supervisor replay passed. Nine of eighteen daemon
tests still failed at Pulse admission on the rights fixtures. Those failures concern a
different combination of mandatory facts. They remain relevant even though the
operator and read-only transport comparison now succeeds.

**What the second operator can read after RC-112/T104.** The
[selector](../crates/fss-reference/src/situation_sections.rs) can now share an identity
that a reader can recover from the required items alone. A world may point to a single
mandatory claim carrying its one matching evidence digest. A claim with a contradiction
or withheld text keeps its original basis. The short warning about a pending effect
requires one operation and one matching duty. The complete statement stays in the
sealed frame. The receipt records how to recover the shared identities.

| Local journal observed in the revised fixture | Advisory memory | Required UTF-8 bytes | Minimum tokens | Encoded pack bytes |
|---|---|---:|---:|---:|
| Accepted, one duty open | Loaded | 1,126 | 282 | 2,581 |
| Accepted, one duty open | Unavailable | 1,187 | 297 | 2,642 |
| Verified, no open duty | Loaded | 725 | 182 | 2,005 |
| Verified, no open duty | Unavailable | 786 | 197 | 2,066 |

The [Rust reader](../crates/fss-cli/tests/commissioning_alert_contract.rs) compares two
scopes at each step. Full storage inspection and the bounded metadata read have the same
anchor, context items, operations and open duties. They have **different** pack and
receipt identities. Compare the CLI against the metadata reader. Reusing either
inspection's receipt for the other is an error.

The [loopback receiver](../scripts/e2e/rc_standing.py) priced all seven mandatory items
independently at drain and restart. At the restarted site the 281-token refusal charged
15 reads and 11,629 bytes, with zero output tokens. The 282- and 300-token requests
succeeded. Both transports rejected 301. Brief recovered the facts at the same anchor.
A second duty in a separate synthetic input forced a Pulse refusal and survived in Brief.
The single-duty fixture recorded one local acceptance and no resend. Reconciliation
still requires the library call and its independent proof.

**The compact wire target still fails.** At sequences 8 and 11 the compact JSON alone
occupied 1,679 and 1,681 bytes, excluding the CLI newline. Both exceed 1,536. Hydrating
with the exact grant reproduced the full document. One byte less or a different principal
failed. Track these examples alongside the 27-gap site in RC-80/T73. A token pass cannot
close either wire issue. Replay the [T22 driver](../scripts/e2e/rc_t22_contract.sh) at
the tested commit and inspect `witness-to-receipt`, `pulse_limits` and the two sets
of per-call CLI and MCP byte counts. The costs above are from one Linux fixture,
with no inference about field accuracy or response-time percentiles.

**What made two repeats disagree?** The T22 test executable and publication-cut test
captured their original temporary export at compile time. On `b97cb7055` a second extraction
with the same Cargo target failed before notification because that export had expired.
RC-125/T115 use the package selected for this invocation. Before launching the local
receiver, verify both Python inputs against the compiled bytes and the detector package
against its size and digest. A changed peer and an absent export each refused at `inputs`.
An overlong site path refused at `commission` with the CLI identity above. The Rust owner
forwards only bounded stages, exit codes and known error IDs. A refusal at `orient`
is a separate result. Retain both run records and compare the actual operations.

### Can the read-only viewer continue after a camera restart?

The earlier observer test could go green with references to images the camera never made.
Its first two hashes covered a header and one byte. After restart it used a literal label
and retained the starting stream generation. RC-T116 now takes the supervisor's masked
local observations, including a new frame after restart, and checks the receipts against
the retained ledger. The [reader](../scripts/e2e/rc_t19_contract.sh) separately reconstructs
the FSSA header, counters and all 1,024 luma bytes. Ten stages name frames and two name
case witnesses. Provider answers are injected for controlled faults. These cases cannot
establish accuracy, remote delivery or a second independent observation.

The [transport test](../crates/fss-cli/tests/rc_t19_cli_mcp_observer_readback_contract.rs)
matches typed responses and checks both clients against a cold read. In the working trial,
seven query and follow pairs and six orientations covered sequences 17 and 19.

| Head and view | Operator tokens | Viewer tokens | Storage operations and bytes per orientation |
|---|---:|---:|---:|
| 17, Pulse | 258 | 289 | 27 and 32,823 |
| 19, Pulse with a separate pending duty | Refused | Refused | 29 and 37,582 |
| 19, Brief with the same duty | 1,560 | 1,593 | 29 and 37,582 |

The refusal carried `ERR-AGENT-CONTEXT-INCOMPLETE-001` and zero output tokens. The late beat
left the duty pending. The viewer recovered it in Brief with seven tokens to spare and no
withheld detail. The [context packer](../crates/fss-reference/src/situation_sections.rs)
can share one mandatory root only when the reader can uniquely reconstruct it from the
same required claim. Independent, disputed and redacted facts keep their own accounting.
On the same run the evidence reader accepted the intact transcript and rejected 37 altered
copies, including an old frame, wrong epoch, missing viewer read and false byte count.

The [queue trial](../scripts/e2e/rc_t18_contract.sh) also separates the two cameras.
The slow one dropped four frames and peaked at 6,144 queued bytes. The other dropped
zero and peaked at 9,216. Their synthetic ages were 1.8 and 3.3 seconds respectively.
Those are simulated clock differences. Measure actual end-to-end latency on the intended
deployment before claiming an SLO.

### Can the next caller reach all fourteen operations?

The initial FSS-235 and FSS-242 runs failed before opening the intended mission. The
local MCP parser refused the original inputs. A fresh, ordinary mission exposed a second
problem. The three-caller test credited four reads from a separate transcript, so it
could claim all fourteen operations even when the new mission never used them.

In the [revised trial](../crates/fss-qual-sim/tests/fss_235_transcript_equivalence_harness.rs)
each caller starts with its own copy of the deployment. The test first checks the original
refusal, absence of a session write and reuse of the stream. Then it follows from before
the event, queries events, explains the actual event and asks for the auditor's doctor
envelope alongside the ten other operations. `--agent` and `envelope=true` select this
response. The compatibility view returns a different contract. Count operation IDs only
after comparing the returned rows. In the [dispatch matrix](../crates/fss-qual-sim/tests/fss_242_universal_envelope_dispatch.rs),
an invalid identifier must fail during construction. Retiring a previously valid generation
must independently trigger recovery on dispatch.

| Trial using the 4d1162089 local programs and revised tests | Compared steps | Operation IDs | Response bytes per caller | Sum of step times in seconds, API / CLI / MCP / dispatch |
|---|---:|---:|---:|---:|
| FSS-235 stateful | 22 | 14 | 598,959 | 2.752 / 3.066 / 3.158 / n.a. |
| [FSS-242 stateful](../crates/fss-qual-sim/tests/fss_242_universal_envelope_dispatch_contract.rs) | 21 | 14 | 603,630 | 2.833 / 3.072 / 3.028 / 2.847 |

These are response bodies before outer transport framing. Totals vary with run-specific
values. Within each trial all callers agreed, including on partial results. Doctor
reported `ERR-DOCTOR-ATTENTION-REQUIRED-001` and the bounded wait reported
`ERR-OP-TIMEOUT-001` in FSS-235. Its transcript digest was
`sha256:7669ea8e54d17688b24c65b0ce33fa9261315c5291c20256aade9238e4df869f`.
The four-caller digest was
`sha256:d1be54c2cf42aa47c9a3babf4db7c187768f404399b58b5e53ceff34bfba4e1e`.
All ten tests in the three suites passed, including the separate 17-read comparison,
planted differences and refusal controls. A separate run of the fourth target,
`fss_235_transcript_equivalence`, showed another dependency. After 501 seconds of
compilation on a fresh worker, all four cases failed with `NotFound`. Building the
simulator alone did not build the sibling programs it launches. The
[remote runner](../scripts/e2e/lib.sh) now selects the CLI crosswalk integration test
in the same Cargo invocation for both remote simulator contracts. The later local
reader stages must still pass independently. RC-120 covers this repair. Agreement gives
the caller no permission to act. The installed path, deliberate faults with independent
truth and a source-bound QL-AGENT-001 run are still necessary.

The remote comparison then passed with its companions present. A separate local comparison
still failed on doctor because the simulator had no build admission and its two installed
readers did. The [packager](../scripts/package_cli.py) now passes a single source report
to both builds, checks the emitted CLI and MCP identities and rechecks files after comparison.
A shared-checkout trial passed ten tests in 13.78, 2.47 and 15.88 seconds by suite. It was
explicitly `diagnostic_only`. A fresh archive accepted matching readers and refused a
Git/archive mix for this comparison even when both named the same manifest.

Both full scripts subsequently passed against archive tree `10449fa35`.
I independently admitted that source, checked the installed CLI, two
aliases and MCP from each run, and found both the admission and manifest
digests in each live Rust test program. Each remote worker built its
own companions. The [handoff](SESSION_HANDOFF_2026-12-22_REALITY_CHECK.json)
records the hashes and the worker comparisons under `transcript_equivalence`.

| Script | Worker comparisons | Local suites, cases run | Skips | Elapsed |
|---|---:|---|---:|---:|
| [FSS-235](../scripts/e2e/fss_235_transcript_equivalence.sh) | 4 | 8 unit, 3 live, 30 crosswalk | 0 | 18,249.296 s |
| [FSS-242](../scripts/e2e/fss_242_universal_envelope_dispatch.sh) | 3 | 8 unit, 5 + 2 + 4 core, 4 live | 0 | 17,524.077 s |

These times include building the readers and waiting for workers. Each
live suite required its own fourteen-operation lifecycle and detected
deliberately changed responses. The worker checks observed no duplicate
commit after a lost acknowledgement. The source was a clean archive.
The earlier stateful byte counts belong to the earlier program.

### One acceptance test for the first operator handoff

Keep the three recordings as the reproducible control. Then use a **separate** authorized
two-source fixture and a recording receiver on loopback. Freeze the input identities, rights,
fault schedule and expected ledger prefix before startup. An independent process gets the
installed package, the agreed recovery inputs and its own grant. Withhold the producer's
checkout, caches, original deployment, conversation and live session. Compare each run with a
no-fault sibling and with one valid but unrelated incident. Require all of these observations.

1. **Observe.** Silence one source during the event, then restore transport without the two
   fresh samples needed for readiness. Keep the precise uncovered period and shared failures.
   Another angle can support a detection. It cannot make the lost interval observable.
2. **Decide.** Compare full, bounded and recovered decisions. Keep explicit abstention when
   evidence is insufficient. Check the exact budget, one unit short, a late cancellation and
   one revoked right. A refused read must account for work already spent. A client must be
   able to execute each offered continuation, obtain a named invalidator or stop.
3. **Interrupt.** On the permitted branch only, drop the acknowledgement after the receiver
   durably accepts a request. Cut before publication, after publication but before the local
   acknowledgement, and at the archive root. Distinguish zero sends from one accepted send
   with unknown outcome. Never resolve ambiguity by resending.
4. **Recover.** Reopen at the committed prefix and independently check root, event, gap,
   outstanding obligations and restored authority. Reconcile a matching receiver record once.
   Withhold that record and require a visible unresolved obligation and owner. Revoke access
   and require a bounded reason for withheld evidence. A held descendant prevents a completed
   deletion claim.
5. **Score.** Stop on the first lost critical fact, incorrect effect count, exceeded limit,
   cross-site substitution or unaccounted debit. Retain the shortest failing schedule. Compare
   successes, refusals, time to the first usable answer, actual bytes, tokens, operator actions,
   peak resident memory and remaining obligations at equal evidence and authority. A fast refusal
   is a refusal. No single score can compensate for a wrong action.

RC-55/T48 own the incident and the independent reader. RC-69/T62 own independent custody.
RC-71/T64 consume both and separately verify each release prerequisite. Preserve the offline
trial when owner hardware, field labels or a native host are unavailable.

### First delivery sequence

1. **Restore trust in what was run (P0).** RC-52/53/89 establish binary, test, source and
   receipt identity. Restore the pinned formatting and lint baseline. RC-98 and RC-61 consume a
   per-feature inventory with an executable control, refusal and independently readable outcome.
   Remove an installed producer while retaining its symbol and require the claim to weaken.
2. **Make recovery usable first (P0).** RC-80/84/85/90 must work on the three-recording
   incident and an empty control. Vary bytes and spend independently. RC-54/55 join revoked
   observation, uncertain delivery, archive and a second reader. Until recovery is possible,
   hold the effect and identify its owner.
3. **Commission one bounded site (P0).** RC-75/76/93 establish real source and clock evidence.
   RC-70 handles changed rights. RC-95, RC-97 and RC-56 require calibrated, independently
   observed outcomes. Keep missing hardware or cohorts explicitly pending. RC-96 remains
   optional and must preserve the default local operating mode.
4. **Measure the deployed path (P1).** RC-57/58/65/77/99/100/103 instrument actual work.
   Keep independent numeric correctness work runnable before integration. RC-68/92/101/102
   must prove improved decisions at equal authority and cost. RC-67 evaluates proposals on
   later tasks without mutating historical evidence.
5. **Recover, delete, then qualify (P0 release prerequisites).** RC-66/69/86/87/88 exercise
   independent custody, explicit refusal, holds, reversible preparation and reconciliation.
   RC-63 ties each requirement to its proof. RC-71/T64 pull one valid prerequisite at a time
   from a whole-site replay and the release matrix. Publish nothing on partial evidence.

### What must be measured, and where

**Which limits failed in optimized builds?** I repeated two failures in the
`4d1162089` Git archive with the pinned release profile. The host was shared with
other builds. Keep the failed samples and rerun on the controlled native host before
assigning a cause. The limits below belong to the tests. They cannot replace the
end-to-end SLOs.

* [Four concurrent readers](../crates/fss-cli/tests/mcp_14_ops_adversarial_e2e/scenario3_concurrency.rs)
  made 104 requests against eight simulated cameras. The statistic pools 24 timed
  orientation and query calls per reader, excluding the eight additional calls. It uses
  index 94 of the 96 sorted latencies, starting at zero. The first optimized run yielded
  17.016 ms against a strict <15 ms. The peak ring took 292,138 bytes with 124 verified
  batches and 24 corroborated events. All four other tests in the binary passed.
  Ten repeats of the same executable (`fee4ad1bed88…`) returned 35.169, 27.777, 28.881,
  35.126, 32.708, 25.158, 32.079, 36.088, 39.423 and 24.691 ms. RC-119/T107 require
  raw samples per reader, full result comparison and independent recomputation. Reducing
  concurrency or counting only the fastest reader changes the question.
  On `b97cb7055`, ten more release trials on one executable (`94888617a50c…`)
  ranged from 10.672 to 38.351 ms. **Only one of ten met the limit.** Preserve the
  whole series. An isolated successful retry can mask this failure.
* The [scale benchmark](../crates/fss-projection-store/tests/scale_million_commit_benchmark.rs)
  performed one million logical commits for 100 cameras in **201 waves**, publishing
  104,520 roots and creating 5,000 events. It took five reopen samples per milestone
  after checkpointing, dropping the writer and loading the current snapshot. The checks
  compare ledger roots, sequence, snapshot digest and recovery mode. They omit process
  startup, a cold OS page cache, a damaged tail and the first authorized operator read.
  Its fast `orient_summary` is an in-process projection. Measure CLI and MCP separately.

| Profile | Ingest commits/s | Peak RSS MiB | Factor at 10 Hz per camera (<0.30) | Projection reopen p95 ms (<15) | Merkle reopen p95 ms (<15) |
|---|---:|---:|---:|---:|---:|
| Test, unoptimized | 1,634.4 | 146.504 | 0.611836 | 131.880 | 109.059 |
| Release, first run | 18,496.2 | 143.836 | 0.054065 | 22.756 | 17.767 |
| Release, second run | 14,890.2 | 143.676 | 0.067158 | 21.600 | 16.926 |
| Release, third run | 18,714.1 | 143.754 | 0.053436 | 20.834 | 16.243 |

All three release trials passed all four scrubs and failed both reopen limits. Ingest
occupied 54.065 s of 578.53 s in the first. The other trials took 761.67 and 881.29 s
on the shared host. Each used a fresh output root and the same executable
(`sha256:03c83d7baa36e62556f1fb9923569edcd22dc88f4b819777f242ac375e0a719d`).
Inspect the [test's](../crates/fss-projection-store/tests/scale_million_commit_benchmark.rs)
`FSS_SCALE_LOG_DIR/scale_million_report.json` even on failure. Its SHA-256 digests in
run order were `a1b1aba1a3b4c8212e22351445357bb3f366a80d35d08b897e5aa0373c719341`,
`177f3e318c6edd5cd1d2dcb885df977fdaefdf97bdf4be95caeb8684c33d11be` and
`ba45e9ac11d96b3835e4d16d88ab57089f608ab0be6247d738af70aa7ae90507`.
The other failing counter would be invisible in the final panic alone. Keep this
work with `fss-h0r1h` and require both counters to pass on the same trial.

At intake, [the SLO registry](../registries/SLOS.md) listed **28 targets and zero achieved**.
Keep SLO-PRIVACY-001 as a tombstone pointing to SLO-DELETE-001. All 28 have corresponding
`slo_*.rs` modules in `fss-qual-sim`. The 25 issues titled “Qualify SLO…” and the three
additional RC-41/42/43 implementations were closed. A literal join of each active ID to
nonterminal issue titles, descriptions, design, acceptance and notes missed 19. Counting the
entire JSONL record including comments reduced that to four — QUIESCENCE, MODEL, RECOVERY and
RELEASE. Those four had 3, 5, 7 and 5 historical matches respectively. Related goals can use
other language. This measures missing traceability, not the absence of all related work.

Use the following measurement groups for RC-58/T51 and RC-63/T56. Each shorthand denotes
`SLO-<name>-001` unless the suffix is explicit. Each individual target needs its own
measurement, scope, exclusions, result and proof root. No averaging across groups.

| Targets | Measure at the actual boundary | Independent failure control |
|---|---|---|
| INGEST, CONTINUITY, LIVE | Compare acknowledgements with recovered segments. Keep eligible wired observation windows, maintenance and battery profiles separate. Target ≥99.9% continuous windows and p95 ≤750 ms from capture to displayed frame on the named LAN. | Freeze the display while the producer advances. Drop a committed segment and rejoin a source. Timers around encoding alone must fail. |
| DETECT, ALERT | Clock the first observable evidence to first hypothesis (p95 ≤1.5 s on the declared edge profile), then corroboration to dispatch (p95 ≤3 s on a healthy channel). Report delivery separately. | Shift first visibility, censor a miss, lose an acknowledgement and disable the channel. No success inferred from queueing. |
| CAL, MODEL | Verify held-out pose/time residuals and calibration on the exact rig. Match model bytes, operator coverage, tolerances, hardware, fallback and repair to one generation. | Move one camera or change one model generation and require only affected results to lapse. |
| QUALITY, RECALL, FALSE-ALERT | Freeze splits by property and episode. Compute event AUPRC, a recall lower bound and a false-alert upper bound per eligible property-day at a fixed operating point. | Hold out nights and sites. Duplicate a camera or clip and require unchanged exposure. GATE-080 owns thresholds fixed before evaluation. |
| QUERY, AGENT, AGENT-ORIENT, AGENT-FOLLOW, AGENT-RESUME | Measure warm bounded status query p95 ≤100 ms, initial answer ≤800 tokens and ≤250 ms, cold orientation p95 ≤2 calls and ≤1,600 output tokens, local committed follow p95 ≤250 ms, resume p95 ≤750 ms. | Include refusals and clock uncertainty. Separate transport bytes, view tokens and paid reconstruction. A fresh process on a tiny ledger cannot certify the reference workload. |
| AGENT-COMPRESSION, AGENT-HANDOFF, AGENT-OBLIGATION, AGENT-ROBUSTNESS | Independently reconstruct every critical fact, protected world, clamp, gap, duty and changed right after transfer. Require zero silent losses and an owner or explicit indeterminacy for every effect. | Remove a single contradiction or lapse a right between prepare and resume. A small reply with a wrong next action fails. |
| AGENT-DECISION, AGENT-ACCRETION | Compare full-context and bounded decisions at fixed safety. For reviewed proposals score future held-out success per resource plus harm and operator burden. | Blind the reader to treatment. Replay a stale proposal, an initially cheap but correlated probe and an unrecoverable paid read. |
| ARCHIVE, DELETE, RECOVERY | Reopen scheduled restore samples under independent custody. Reconcile every descendant by policy deadline. Time checkpoint verification and bounded replay through the first authorized read. | Withhold the writer and cache. Include a corrupt tail, ambiguous completion, a held copy and a missing backend. |
| COST-001, COST-002 | Meter energy and cognition per eligible camera-month, plus object requests, bytes, retries and restores at the dated regional tariff. | Recompute from raw counters. Meter resets, missing intervals or a different price manifest invalidate the estimate. |
| QUIESCENCE | Count owned tasks, child processes and descriptors before, during and after bounded shutdown across every admitted host class. | Keep one descriptor or worker alive. The [pool tests](SLO_QUIESCENCE_001_QUALIFICATION.md) explicitly exclude this operating-system proof. |
| RELEASE | Recompute every native asset and receipt against one source, toolchain and sibling closure. Require child retrieval before publication of the release root. | Substitute a rehearsal, stale sibling, missing target or unrelated valid receipt. Neither success on another host nor a matching filename repairs it. |

The [release registry](../architecture/release_qualification.json) marks all 16 required lanes
`specified`. POLICY and RUST establish the build inputs and executable tests. LAB supplies
schedule and fault controls. ADAPTER, MEDIA, ARCHIVE, MODEL and GEOMETRY need exact tuples.
THREAT and AGENT need their respective sealed cohorts. PRIVACY and SCALE need the deployed
profile, including the separate 100-camera, million-commit scale trial. LINUX, MACOS and
WINDOWS need native asset evidence for linux-x86_64, darwin-arm64 and windows-x86_64.
RELEASE must bind them all. Extra diagnostic lane names in scripts cannot replace a registry row.

### Which problems from the interrupted review still reproduce?

The earlier review started from `5a757d248`. The first complete test run here
used `4d1162089`. I matched eight named results in each of three workspace logs
by full test name. The two laboratory scenarios, the published watch preview,
dynamic orientation, full agent handoff, the 14-operation MCP rehearsal and
HEVC configuration refusal all passed on all three revisions. The zone dwell
case failed on the first at the catalog-load and assessment-work assertion in
[its fixture](../crates/fss-cli/tests/fixtures/package_zones_cli.py). It passed
on `b97cb7055` and `b05dd4e36`. Those logs contain no `reference contract error: evidence_required`. That narrows the investigation to the failures
below. It gives no assurance about an untested camera or the release gate.

**The adapter discrepancy survives installation.** Take the archived release
at `b05dd4e36` and the debug installer input for `c990d400a`. Compare `fss capabilities --json` with the installed daemon. This preview uses
the [same parser](../crates/fss-daemon/src/manifest_parse.rs) as the supervisor.
In a fresh directory, use this incomplete document as `camera.json`.

```json
{"schema":"fss.site_manifest.v2","site_id":"site:lab","generation":1,"cameras":[{"sensor_id":"sensor:front","adapter":"synthetic"}]}
```

From that directory run

```sh
fss-daemon event-holds preview --manifest camera.json --root never-open --event-id event:lab --json
```

Change only `adapter`. All calls must exit 1
with `ERR-DAEMON-MANIFEST-INVALID-001` and leave the directory unchanged.
The reason identifies which field the parser reached.

| Spelling | First refusal on both builds |
|---|---|
| `synthetic`, `rtsp`, `rtsp_hevc`, `tutk`, `unifi_protect`, `onvif_http` | Missing `endpoint`. The adapter name was recognized. |
| `uvc`, `tuya` | Unsupported camera adapter. Each still has an implemented entry in the catalog. |

An endpoint was deliberately absent in every case. This tests the path to
configuration. It measures no streaming, decoder behavior or device support.
RC-93 and RC-96 need a supervised capture and shutdown with evidence before
the corresponding operator workflow can be advertised.

### Which findings survived a second clean build?

The December 22 measurements above describe successive experiments. This table uses
`b05dd4e36aa25647f1ab7a6eb8fe3562599cad2d`, tree
`77f9b861393ff422f255dee056008d109323e601`, on shared Linux x86-64 with the pinned
December 7 nightly. I used a private, short temporary root for local sockets and
separate targets for the Git checkout and the archive. These are independent checks.
A pass in one row cannot complete a failed row.

The full archive command `cargo test --workspace --all-targets --locked --offline
--no-fail-fast -- --test-threads=4` finished after 2 h 21 min 37 s. The 1,415
test summaries contained 20,693 passes, six failures and 72 ignored tests.
The separate documentation run passed 38 tests. Three failures concern latency,
two concern socket path length and one requires Git. The following tests show
what can still be concluded in these conditions.

| Reproduction | Result | Remaining question |
|---|---|---|
| `scripts/e2e/rc_t18_contract.sh` and `rc_t19_contract.sh` with that SHA | T18 passed six tests and 18 observations. Slow and fast cameras dropped 4 and 0 frames. Simulated delivery ages reached 1.65 and 3.30 s. T19 passed 21 cases in four targets and 12 stages. Independent readers refused 19 and 37 altered transcripts. | The times are simulated. Recheck field age, rights and gaps with independent clocks. |
| `rc_t22_contract.sh` twice with the same Cargo target and a new export per run | 31 cases in ten stages each time. Each run included one acceptance, verification and no duplicate dispatch. T25 passed 20 cases in five stages. | The daemon built before the tests and the daemon used by the receiver have different bytes. Match the hash at the point of use. The repeated campaigns cannot substitute for a field receiver. |
| `scripts/e2e/fss_235_transcript_equivalence.sh` | All 12 log rows, including the remote comparisons and the local readers, passed. The live command ran with the four installed names and one admission matching the source. | Compare FSS-242 independently. Earlier remote disk and slot refusals supplied no simulator result. A later remote run passed the 11 fault cases and 14-operation checks, then the local source changed during the reader build. The packager refused the comparison. |
| `scripts/lanes/agent.sh` with Cargo enabled | Ten steps, 660 Rust tests. I checked all 93,271 bytes of step logs against their digests. | This tests the lane script separately. Require the outer qualifier, matching host and bundle, and independent cohort evidence. |
| `http_wire_replay` at 1, 6 and 17 threads | Eight repetitions of all 17 tests at each width passed, 408 total. | Continue to require the finite read and duration budgets. |
| Installed Git debug and archive release builds, fresh site, two stops | The originals stayed healthy but backup planning refused after each stop. A byte-identical copy retained the ledger anchor while both daemon journals refused the new namespace. | Preserve the refusal. Prove the positive restore with the original dispatch path unavailable. |
| `scripts/qualify.sh --lane docs` and `--lane rust` | Eight documentation steps passed. The Rust receipt failed at command 130, formatting. Both used degraded network isolation. | Documentation success has the policy identifier in its receipt. It proves only the named commands. Keep the full release matrix open. |

**Performance remains an operator risk.** The archived debug workspace reported
42.376 ms warm orientation p99 and 56.044 ms mixed-reader p99 against strict 10 and
15 ms limits. The million-commit test recorded a 126.863 ms MVCC cold-open p95
against 15 ms. Three separate debug repeats failed both MCP limits. The release
lifecycle passed in the five repeated trials. The concurrent test on the same release
executable measured 10.268, 10.803, 22.028, 37.899 and 33.208 ms. Three failures
in five trials justify retaining the failure. These samples cannot establish a fleet
percentile or identify contention as the cause. Use RC-119/T107 on an isolated host
before selecting an optimization.

**Two different meanings of a failed test.** The release-build receipt test needs
a Git source, which a `git archive` lacks. Two `status_real_root` cases also failed
in that archive, before reaching the checks they named. Their socket paths included
a deep build directory. RC-T113 now uses private, short Unix socket paths for those
cases. Keep the separate 107-byte acceptance and 108-byte refusal at commissioning.
All 15 status cases must reach their assertions in a deep target. Keep the archive
result separate from the Git-only release test.

### How much headroom does the operator have?

I compared the final million-commit row from each complete set of five
milestones. Each used 201 waves. Times below are ms on the shared Linux
host in the unoptimized test profile. Warm and concurrent reads each have a
strict p99 target. Each reopen component has a separate p95 target.

| Source | Warm <10 | Concurrent <15 | MVCC <15 | Merkle <15 | Total reopen p95 | Total maximum |
|---|---:|---:|---:|---:|---:|---:|
| `4d1162089` | 20.611 | 51.121 | 131.880 | 109.059 | 239.461 | 242.501 |
| `b97cb7055` | 53.183 | 98.796 | 133.201 | 115.648 | 246.704 | 258.949 |
| `b05dd4e36` | 42.376 | 56.044 | 126.863 | 103.911 | 230.536 | 230.999 |
| Tree `a6747f275` | 34.048 | 86.915 | 208.050 | 163.240 | 376.142 | 377.577 |
| Tree `fc40406cf` | 60.858 | 84.095 | 181.504 | 146.404 | 330.475 | 330.931 |
| Tree `52a75ba3f` | 57.031 | 89.130 | 184.099 | 149.203 | 337.957 | 366.068 |
| Tree `783d5508b` | 60.510 | 75.369 | 181.184 | 153.299 | 335.354 | 353.969 |
| Tree `10449fa35` | 58.018 | 190.613 | 190.539 | 152.721 | 343.147 | 354.133 |
| Tree `1e7e0934f` | 48.444 | 73.087 | 190.281 | 154.798 | 345.083 | 350.547 |

Each reopen figure comes from five samples. The [estimator](../crates/fss-projection-store/tests/scale_million_commit_benchmark.rs)
takes index `floor((n - 1) * q)`. For five samples both p95 and p99 select the
fourth value in ascending order. Compare the maximum as well. Use the observed
total for each sample. Adding component percentiles would give a different
answer. No row in this table measures time to the first authorized action.

The [10,000-session test](../crates/fss-projection-store/tests/agent_scale_contract.rs)
also changed outcome. It checks a cold open below 10 ms and orientation below
5 ms with 50 duties still open, 25 of them indeterminate. At `4d1162089` the
times were 9.653 and 5.097 ms. The case passed on the next two builds. At
tree `a6747f275` it took 11.595 and 6.398 ms in the workspace. Nine of ten
repeats of that debug executable passed. The fifth took 9.632 and 5.085 ms.
The data stayed at 10,050 effects in ten epochs and 500 learning entries.
Neither one pass nor a failed run on a shared host predicts isolated latency.
Keep both observations with RC-T98.

**Full transport retest.** On the `b05dd4e36` export the FSS-242 replay
completed all eleven log entries. Its fault matrix exercised eleven cases
and all fourteen registered operations. The companion FSS-235 run on that
export stopped at a remote admission error. The three local comparisons
completed. I checked the four program names and their actual bytes across
runs. Both used the same local readers. A later change to the admission
rules rejected those historical programs as stale. Keep the result with
the policies and source that produced it.

### What a second operator sees at a fixed ledger head

**A false zero was reproducible.** With both installations above, I compared six
stopped local sites. For four, `fss status`, the Brief and the ordinary dashboard
reported one open duty. The live snapshot and terminal reported zero. For the
two already verified deliveries, all readers returned zero. In each case the
ledger anchor agreed and the site bytes were unchanged. The discrepancy also
reached the live page in Chrome. Restarting the browser cannot find a duty that
the server never included.

The [repair](../crates/fss-cli/src/bin/fss-dashboard/live_readonly_store.rs)
compares site, sequence, state and history roots before combining the retained
projection with the canonical journal inventory. The journal has its own witness.
RC-128/T121 require a repeated read even when the ledger does not move. One
operation mirrored in both journals counts once. Two distinct operations count
twice. Conflicting copies refuse the read. The [operator guide](dashboard.md#check-a-pending-delivery)
distinguishes journal integrity from delivery verification.

Use a stopped, synthetic T22 site and the
[browser test](../tests/test_dashboard_browser.py). Retain the committed ledger,
objects and projections. Leave the daemon off and never launch a send. Open one
stream and append known bytes from the previously recorded receipt sequence.

| Observation at sequence 13 | Expected live page and independent read |
|---|---|
| Standing file absent | Unknown total. The overview and spatial inspector also show the observed subtotals. |
| Three committed records | One pending operation with a journal digest. Preserve the coverage gap, show reconciliation guidance and prohibit resend. |
| Twelve bytes of the fourth record | Clear every pane, publish `resnapshot_required`, return 503 on the snapshot route. |
| All five records | On the same subscription show the same operation verified, a new digest and zero remaining duties. Check with fresh status and Brief reads. |

The first live implementation reported 14,584 bytes for the pending site and
15,668 after verification. Both were short by **594 bytes**. I compared a
read-only snapshot with bytes returned by `read` and `pread64` on files
inside each synthetic root. The install came from the same source inventory as
`c990d400a`. No write opens occurred. The error was in the shared native
reader. It scanned the catalog, then reread eleven complete records. It counted
only the 86-byte payload each time. The extra 50-byte header and four-byte
trailer cost 54 bytes on every reread, including repeated digests.

| Charge at the same sequence and head | One pending | Verified |
|---|---:|---:|
| Layout and epoch | 248 + 9,954 | 248 + 9,954 |
| Primary journal and two reads of the standing journal | 0 + 2 × 1,018 | 0 + 2 × 1,560 |
| Pack scans and rereads | 28 × 50 + 11 × 140 | 28 × 50 + 11 × 140 |
| Total canonical file bytes, 48 budgeted attempts | 15,178 | 16,262 |
| Projection file bytes, 59 budgeted attempts | 8,080 | 8,080 |
| Combined | 23,258 | 24,342 |

One budgeted attempt can issue several system calls. The
[independent browser check](../tests/test_dashboard_browser.py) derives these
costs from the fixture, including the projection. A separate observer recheck
added an already counted ledger prefix. Test that path independently so an
overcharge cannot conceal the missing record bytes.

A separate control changed only the presented frame. Ten examples, including a
contradictory zero, a missing receipt, a relabelled scope and negative work,
reached the old display. The revised browser retires the frame and requires a
fresh read. Consistency checks on a frame cannot authenticate the source.

**The budget must follow the bytes.** At the native metadata entry point,
an empty epoch with a 90-byte header was readable with an 89-byte limit. A
different status reader had a precheck. RC-130/T123 apply the canonical ledger
meter before reading the header or another record, across epochs, with a
separate cumulative journal limit. Include catalog entries, pack header probes,
snapshot and WAL attempts. Skip media payloads. Repeat at the exact limit and
one byte below it and cancel during traversal. A refused read cannot be priced
as an empty ledger.

On tree `2ff50d8c5` all 66 cases across six epoch and backup suites
passed. The separate 100,000-object run opened sequence 120 in 1,304 ms
with a 23,230,319-byte checkpoint. The two-epoch test denied the final
byte, record or epoch in separate runs. It also interrupted the first
header. The ledger head, history root and both files stayed unchanged.
The native library passed 3,016 tests with two ignored. A separate ten-target
run passed 41. On tree `52a75ba3f` the installed dashboard then charged
exactly the 23,258 and 24,342 bytes above. I excluded the earlier run
that [reused the wrong program](#how-a-green-test-can-belong-to-another-checkout).

**Follow the suggested action unchanged.** The old offline hint lacked a
manifest. A review suggestion named an unsupported acknowledgement, and a
manifest digest could be mistaken for the import identity that a hold requires.
RC-129/T122 exercise the [IPC diagnosis](../crates/fss-ipc/src/error.rs) and
[command templates](../crates/fss-cli/tests/agent_rehearsal_contract.rs) with a
quoted destination, actual event and real import receipt. A substituted manifest
digest yielded `ERR-HOLD-STORAGE-001`. Keep that negative control. Show a
read-only diagnostic and the prerequisites for each action, with distinct
preparation and dispatch approval. The page grants no authority.

**Recheck on two installations.** The debug and optimized builds used
tree `c9c1e8835`, which differed from commit `c990d400a` only in the issue
export. Neither binary claims Git provenance. On 17 stopped synthetic
sites the two installations agreed on all 51 dashboard reads apiece. Damaged
epochs or packs, missing versus empty standing coverage, damage
to the projection and a torn primary journal exercise different causes of
failure. See the [handoff](SESSION_HANDOFF_2026-12-22_REALITY_CHECK.json)
for each response. The offline reader can still use the canonical journal
when the live projection cannot open. On a single browser subscription the
incomplete fourth record cleared the previous answer in 180 and 285 ms.
The completed journal recovered in 201 and 200 ms. The head stayed at 13.
Those installations still undercounted bytes.

I then ran the words offered to the operator at both installations. Each of
the 23 invocations per site had the expected outcome. One deployment name
contained an apostrophe, space, comma and Greek letter. I kept the shell out
of execution and compared the displayed text with the supplied argument
array. An offline diagnosis, a read of the current revision, a proposed
review and a proposed hold all left the inventory unchanged. Opening an
agent session took each site from 144 to 154 files. The plan and stale
approval exercise ended at 161. The effect journals and media were unchanged.
There was no listener contact. A subsequent status read found no outstanding
obligation and changed no file. These measurements distinguish previewing a
hold from opening a session to plan an alert.

### Can an operator tell whether the first command writes?

**Do not run a command to find out what it will do.** On the two installations
of `b05dd4e36`, `fss media import --help` promised a preview without writes.
Each real import immediately created 36 files under a fresh private destination.
Neither command included `--approve`. The verifier then read the same import
identity. On those same sites, `fss backup plan --allow-originals` with a proposed
bundle returned an approval and left the file inventory and every digest unchanged.
No bundle appeared. The input was [the 8×8 JPEG](../crates/fss-cli/tests/fixtures/retained_file_8x8.jpg).
A JSON response is a format choice. It gives no evidence that an invocation is a dry run.

Both help trees agreed, including the mistakes. Of 69 ordinary verb pages, 15
promised a write-free preview without listing an approval flag. One more listed
an approval the owner did not accept. The root index missed `archive copy-root`
and four observer actions. Migration is the seventieth registry entry. Typing
its descriptive name `v1-to-v2` after `fss migrate` produced
`ERR-CLI-TRAILING-ARGUMENT-001`, exit 2 and `effect_started=false`. Use
`fss migrate --from <v1-root> --to <new-v2-root>`.

RC-131/T124 compare the [index](../crates/fss-cli/src/fss_cmd.rs), [domain table](../crates/fss-cli/src/unified/domains.rs)
and [help](../crates/fss-cli/src/unified/help.rs) with the [real parser](../crates/fss-cli/tests/unified_cli_grammar_contract.rs).
Treat an import, detection with `--retain yes`, a review, a prepared alert and
a dispatched alert as different operations. Check explicit network permission
separately. Keep an unavailable approval unavailable. Compare `-h` with `--help`
for the root, 15 domains and 69 selectors on each installed build. A match tests
the published instructions. It cannot confirm every device, optional flag or
remote action. Keep `fss-x4a.31.5.4` and RC-104/T97 open for that wider claim.

The two installations from tree `c9c1e8835` passed **340 comparisons with the expected help**
across 85 pages, two spellings and two builds. Each exited zero with no
stderr and left the temporary directory empty. The root help kept the
25,099 bytes before the index. Both parsers rejected the old migration
selector with `ERR-CLI-TRAILING-ARGUMENT-001` and no effect. The same
direct import produced 36 files in both runs, and both backup plans
preserved the input bytes. I also changed the displayed index in memory.
Deleting, duplicating or substituting a selector and inserting a positional
migration token each failed the check. Two identical binaries can give the same incorrect advice.

### Did the qualifier use the disk it checked?

On `b05dd4e36`, the Rust preflight accepted a target on a volume with 39.13%
free. Cargo metadata then reported both output directories under the repository
on a different volume, below the 14% floor. The explicit build flag covered only
some commands. Compare `capacity-preflight.log` and `metadata.log` inside one
receipt before interpreting a successful capacity check.

RC-127/T120 resolve the selected directory once, pass it through the scrubbed
environment to nested commands, and check Cargo's own two directory reports.
[The capacity check](../scripts/capacity_check.py) and semantic-plane doctest
reader run as external commands under the same network policy. Try an explicit
path with spaces and a conflicting inherited path, then the environment default
from another directory. Repeat on a volume that refuses admission. The latter
must stop before any compilation. Retain the original four capacity outcomes.
An unavailable measurement supplies no positive capacity evidence. This host
cannot supply a passing required namespace seal.

### What a clean installer actually checks

The December 22 tree checks changed after the baseline. `3bd21cab5` added
controls for Git status, unlisted archive members, unreadable inputs and three
program identities. Its [provenance suite](../tests/test_rc_t82_tree_provenance.py)
passed all 15 original cases. That included an independent program opening a
stale installation and refusing it. The installation command itself still
published a destination without asking the three programs which source they used.

Hold the clean source and successful Cargo result fixed. Change a program's
identity, change them all together, omit the identity or substitute a different
response schema. Exercise both `--build` and a completed local Cargo message
file, selecting just the CLI, both readers and the full trio. Count the all-stale
case only once for a singleton. All six positive paths passed. So did all 22
paths that should have refused. A separate unchanged reader pair using
`--root` was rejected because the comparison checked the script's own repository.

[Packaging](../scripts/package_cli.py) now probes the staged copies for
`--require-clean`. It checks each selected owner's response type, source mode,
tree, manifest, admission and agreement with the others. It checks the selected
tree again before publishing. The 22 mismatches left the destination absent.
Changing the source during the final identity query also prevented publication.
The 17 provenance, 18 packaging and eight cross-surface tests passed together.
The controlled substitutions use small executable fixtures. Test real programs
separately with RC-89/T82. These checks presume trusted local inputs. A self-report
alone cannot prove the build environment, independent native custody or reliability.

**A real Cargo check exposed the difference.** I used a clean archive of tree
`a6747f275` and the completed output of `cargo build --locked --offline -p fss-cli
-p fss-daemon --bins --message-format=json-render-diagnostics`. The earlier
installer published the three programs. Its installed test passed, including the
46 companion names and 216 schemas. All three programs reported
`unbound_diagnostic_only` to an independent process. With the same source,
executables and Cargo output, the revised installer returned
`ERR-BINARY-PROVENANCE-STALE` in nine seconds and left no destination.
Use a provenance-aware build for the positive control. A working help command
cannot establish which source produced it.

### Do all three readers admit the same source?

[ADR-0013](adr/ADR-0013-layered-repository-integrity-manifest.md) gives the
[release audit](../scripts/manifest_audit.py) authority over the source set.
At `96385df4f`, the [standalone check](../scripts/tree_admission_check.py)
agreed with it on two valid archives and refused an unlisted source. It admitted
seven more archives the audit refused. One repeated a path in the base, one in
the delta, one repeated an unchanged base entry in the delta, one declared an
unsupported removal, one had no rows, one lacked the delta and one used a
second spelling for a path. Both original valid representations were equivalent.
These small archives used the committed auditor and one text file.

The [RC runner](../scripts/e2e/rc_runner_guard.py) independently accepted a
stale digest for a committed source. A Git checkout with a correctly listed
non-ASCII name could also be refused because the checker read a quoted path.
A structural inspection with `--skip-content-hash` returned a clean disposition
even with `--require-clean`. The Rust lane used that shortcut for build identity.

RC-132/T125 share the row rules and merge policy. Each reader still checks its
own inputs. For Git, compare NUL-delimited names with the index and inspect
the actual blobs for the requested revision. For an archive, enumerate the
mounted source and withhold Git identity. For release, verify the whole
inventory and the separately encoded
[qualification root](../LOCAL_QUALIFICATION_AND_RELEASE.md#rel-inv-002--clean-source-identity).
On `c990d400a` the selected-commit read took 4.715 seconds for 9,959 sources.
The archive and Git reader agreed on binary root `sha256:b2c9b7a782ac…`.
The audit returned `sha256:6cbc88396239…`. Comparing those two strings for equality
would reject the right inputs. The [paired tests](../tests/test_rc_t82_tree_provenance.py)
compute both formats independently, including the changed and added rows.
A redundant delta introduced during the private identity probe blocked
publication even though every source digest stayed the same. Structural
inspection is diagnostic only. Check the separately logged full Rust binding
before relying on a compiler result.

### What the crash tests can and cannot prove

**One failure remains material after 600 successful cuts.** In the `b97cb7055` Linux
workspace run, `sigkill_crash_cut_recovery_campaign_50_cuts` stopped at `CorruptPack`,
epoch 1, sequence 10, offset 2,102. The decoder found a length extending beyond the
available bytes. The [campaign](../crates/fss-projection-store/tests/scale_sigkill_e2e.rs)
writes its detailed report after the recovery assertions. It did not preserve the
failed prefix, exact kill position and last independently acknowledged set together.
There is no evidence here of a lost acknowledgement or of destroyed footage.

I ran that executable again in twelve fresh directories, six on scratch disk and six
on temporary storage. It reported 120 cuts in each of five phases, with no reported
losses, partial roots or orphans. The executable SHA-256 was
`265557568b358ae5cb542ed3f9d1609b1cb1d5c1a98c0f1bcc5c21a235783b73`. The ordered
JSONL digest was `c1df86522fd53196c691dd71deb620a8958fc7616023feb47305b172fc3529c4`.
Some summary fields are constants after successful assertions. Those runs cannot
reconstruct the first failure or establish a field failure rate.

**A repeatable boundary.** Independently of process scheduling, I used `PackStore`
from the same archive with an 8,192-byte target and `Fsync`. Append two distinct raw
2,048-byte objects in one batch to a donor pack. For each trial, use a new root,
append and verify only A, close it and check its bytes against the donor prefix.
Append the first N bytes of the donor's B record to this fixture, sync and reopen
twice. Each record has a 50-byte header, a 2,048-byte body and a 4-byte checksum.

| N bytes of B persisted | First open | Second open |
|---|---|---|
| 0, 1, 4, 49 | A verified. Discarded exactly N incomplete header bytes. | Only A, no further truncation. |
| 50, 51, 1,994, 2,097 | Refused at offset 2,102. Bytes unchanged. | Identical refusal. Bytes unchanged. |
| 2,098, 2,101, 2,102 | A and B verified, including the incomplete checksum cases. | Both verified. |

At 1,994 bytes the file ends at 4,096. This reproduces the **class** of error
without locating the original crash. There are no published roots in this byte test.
A stored object alone does not establish a visible incident.

Keep the [recovery guard](../crates/fss-pack/src/packfile/recovery.rs). A damaged
length in the middle of a file can also extend past its end. Automatically truncating
there can discard previously acknowledged media. RC-126/T118 must distinguish the
two histories using independent durable evidence and preserve the failing schedule
before asserting success. Revisit `fss-x4a.31.1.2` and `.8` with both the byte test
and the real writer campaign. The earlier Apple Silicon measurements remain evidence
about that host.

### What changed when recovery acquired a durable boundary?

At `0f9f1fe91` the pack writer started recording the last acknowledged
prefix and the intended extent in `objects/index/pack-boundary.fssb`.
I retested the resulting [pack contract](../crates/fss-pack/tests/rc_t118_pack_boundary_recovery.rs)
in tree `a981241d4`. All 119 pack tests passed. The four new cases
included the 4,096-byte cut, both durability modes and an invalid boundary
with good later data. An ambiguous open must leave the media intact. An
independent read-only inspection must not repair it. The examples cover 17
offsets in the append case and seven in the seal case. They do not establish
every possible prefix.

On the same tree the debug campaign reported ten real process kills for
each phase. All 50 rows recorded a positive acknowledgement count and a
recovered count at least that high. The JSONL SHA-256 was
`b15a2bd68c85106cc2885a8cae9a14685135a68f9a5887cb21e4f7f7c0a74c65`.
Ten ledger-only cuts verified the chain. The other 40 rows reported pack
scrubs. No row reported loss. This result cannot identify the bytes of
the failed cut on `b97cb7055`.

**The original report reader reached the opposite conclusion.** I isolated
the [reader](../scripts/lanes/scale_benchmark.sh) and held the load and
migration inputs fixed. I reran all three producers from tree `a981241d4`,
with separate output directories, and fed the same four files to both
readers. The migration test covered all six stages. The million-commit
test failed its first reopen assertion. This is a comparison of the readers
against identical debug measurements, with no release authority.

| Input to the reader | Before RC-134 | After RC-134 |
|---|---|---|
| All 50 storage cuts and six migration stages | Rejected the ten ledger rows because their pack-scrub field was null | Accepted the crash roster. Kept the three observed timing failures. |
| Remove the first storage cut and change the ten nulls to true | Accepted the crash roster at 55 rows | Refused the roster. |
| Repeat the second change in a parser fixture where the time checks pass | Reported an overall pass | Refused the roster. |

The reader now checks the required phases, stages, signal results and
summary against the records. It compares the five time-series rows with
the report and recomputes the eight gates. Each invocation keeps a fresh
directory inside the chosen bundle. A failed producer precludes success.
The [tests](../tests/test_qualify_lane_wiring.py) also cover duplicates,
wrong types, a mismatched refusal, a missing measurement and a report that
contradicts its own timings.

After one million commits, MVCC reopened in **189.366 ms** at p95 and
the Merkle ledger in **158.139 ms** at p95, each against a strict 15 ms
limit. At 10 Hz per camera the real-time factor was 0.627023 against a
limit of 0.30. The workload accounted for 109,597,163,520 logical catalog
bytes with 104,953,792 physical bytes written. The orientation and query
checks here are in-memory reads. They cannot establish the separate
live four-client budget.

**Two optimized runs of the same programs.** I ran the full lane on
tree `f57ef60f0` and repeated it in a fresh directory. Both stopped
with exit 101 after recording all three producer results. Each published
104,520 roots and 5,000 events, checked 24 held chunks, evicted 5,632
unheld chunks and reported a clean scrub. I checked the ordered milestones
and the eight workload gates against the four raw files from each run.

| Measurement | First run | Repeat | Requirement |
|---|---:|---:|---:|
| MVCC reopen p95 | 28.709 ms | 55.627 ms | <15 ms |
| Merkle reopen p95 | 21.300 ms | 49.829 ms | <15 ms |
| Total reopen p95 | 49.615 ms | 106.014 ms | Report separately |
| Workload time divided by simulated time at 10 Hz | 0.057751 | 0.100087 | <0.30 |
| Peak RSS | 143.738 MiB | 143.770 MiB | <512 MiB |
| Storage and migration cases | 50 + 6 | 50 + 6 | All required |

The [benchmark](../crates/fss-projection-store/tests/scale_million_commit_benchmark.rs)
selects the fourth of five sorted reopen samples for both p95 and p99.
The sample is small and the host was shared. Both components missed the
limit in both runs even with that convention. Neither run produced a
passing aggregate. Replaying the first optimized run separately reproduced
the reader error with the old code and the two independent timing refusals
with the new code. Removing a storage row and converting the ten ledger
nulls to true fooled the old recovery check again.

**The shorter workload failed earlier.** With `--fast` the same optimized
test printed all five points and then failed at the required eviction.
The last retention pass occurs at wave 20. Fifteen physical chunks at
8 KiB and one half-size proxy per wave total 2,539,520 bytes. All are
younger than the 60-second window and fit in the 4 MiB ring. Additional
names for the same content do not add physical bytes. Both scale files
were absent. The independent storage and migration producers still ran
in that invocation's private directory. RC-T130 uses the full profile's
16 KiB chunks for the smoke run. This raises pressure at the last
retention check to 5,079,040 bytes with the same root count, ring limit,
hold schedule and timing checks.

**RC-T118 remains open.** Some [writer paths](../crates/fss-projection-store/tests/scale_sigkill_e2e.rs)
return on error before recording the cut. The migration test buffers its
rows until the end. The ledger-only success record supplies constants for
orphan count and projection equivalence. A reader cannot turn those fields
into observations. Bind all producer generations, keep progress before a
fallible open, retain a failed outcome and independently verify each claimed
property. A summary alone cannot prove the one recovery the operator needs.

### How a green test can belong to another checkout

I invalidated a library run myself. I put a failing test snapshot and the
repair in one Cargo output directory. The second invocation waited for the
first, compiled nothing and repeated three failures. The requested source
was tree `2ff50d8c5`. Its test executable still contained six references
to the previous export, `8cb20c84c`, and none to the repair. The compiler's
`.d` file also named the earlier `CARGO_MANIFEST_DIR`. Exit codes alone
could not distinguish a faulty repair from the wrong executable.

**The reverse error is more serious.** In a new output directory I alternated
two clean archives. The only new ledger test checks that a rare conservation
error can retain nine full signed residuals without making every ledger result
carry a 144-byte array. It needed no changes to the journal format. All 273
core library tests and strict library Clippy passed on tree `783d5508b`.

| Archive selected for the ledger tests | Source identity supplied to Cargo | Expected | Observed |
|---|---|---:|---:|
| `10449fa35` | No | 3 | 3 |
| `b85ea394f`, which lacks the new test | No | 2 | **3, including the nonexistent test** |
| `b85ea394f` | Yes | 2 | 2 |
| `10449fa35` | Yes | 3 | 3 |
| `b85ea394f` | Yes | 2 | 2 |

Both unbound commands exited zero. They executed identical bytes. The
second took 115 ms. I then passed only the output of the existing
[source admission command](../scripts/tree_admission_check.py)
to the same Cargo invocation for each archive. All three changes in input
forced compilation. This is evidence for the tested crate. Other crates
need a demonstrable dependency on admission or their own isolated output.

For an ordinary diagnostic use a fresh absolute output path per tree and
set both `CARGO_TARGET_DIR` and `CARGO_BUILD_BUILD_DIR` to it. Keep prior
logs. On a repeated run compare the test roster and the executable hash,
then verify the program's source report independently. For qualification
use [the unchanged entrypoint](../scripts/qualify.sh) with the selected
directory. A passing stand-alone test carries no release authority.
RC-110/T103 own this control across runners.

### When does the camera's stall clock start?

The first handshake can fail even though no camera was late. I ran the same
scripted loopback scene with two debug installations, `b05dd4e36` from Git
and `5fc118749` from an archive. Both receivers saw a connection close before
the second control request. One observed trace connected 5.35 seconds after
launch and closed within 8 milliseconds. A separate run allowed the daemon to
drain and saw a zero exit and one gap. The optimized `b05dd4e36` installation
completed the scene. All these runs kept the 5,000 ms camera timeout.

The [supervisor](../crates/fss-daemon/src/supervisor.rs) used the configured
start timestamp for every new connection. The
[live runner](../crates/fss-daemon/src/supervisor_notifications.rs) advanced
the authoritative clock after expensive startup work. An idle first poll could
therefore expire a new connection. The protocol did not have five seconds to
respond.

RC-133/T126 measure time from the initial admission of each camera. A second
camera opening slowly can legitimately leave the first one waiting. The
[paired test](../crates/fss-daemon/src/supervisor_failure_tests.rs) holds the
first tick fixed and changes connected time alone. With a 5 s threshold the connection
survives at 5 s. One nanosecond later an idle poll reports a gap. The
supervisor keeps the source clock, earlier observations, absolute lease
deadlines and any existing retry. A connection never supplies a frame or certifies absence.

**Controlled replay.** I ran two copies of the [standing receiver](../scripts/e2e/rc_standing.py)
side by side on one CPU. Each had its own private synthetic site, receiver and
identity. I repeated the experiment in reverse launch order, using two trees that differ only in supervisor source for the second pair. The clock below
starts when the test requests a daemon process. I sampled it again at the
start of the accepted connection's handshake. It includes process startup
and scheduling. It does not measure a packet round trip.

| Run | Before the correction | With the correction, tree `52a75ba3f` |
|---|---|---|
| Ordinary scheduling, consecutive | Tree `2ff50d8c5` opened after 3.854 s and completed | 3.888 s, completed |
| One CPU, older build first | `5fc118749` opened after 7.520 s. EOF before PLAY, 11 ms later | 7.370 s, completed in 75.528 s |
| One CPU, newer build first | Tree `2ff50d8c5` opened after 10.320 s. The peer lost the pipe sending picture data 62 ms later | 6.744 s, completed in 75.760 s |

Each successful run delivered once to the local receiver and resumed with
one unverified duty. Both loaded runs admitted 282 tokens and returned 1,532
bytes before restart and 1,533 afterward. The two old errors occurred at
different protocol steps. The deterministic clock test separates this
mechanism from a malformed peer or missing acknowledgement. The timings
describe a scheduling experiment, with no inference about real cameras.

**Optimized installation.** I checked all three programs against the
admission for `52a75ba3f`. A fresh receiver began the handshake in
531 ms and finished the incident and restart in 15.768 s. Two more
receivers sharing one CPU began at 885 and 1,037 ms and finished in
18.992 and 19.063 s. All three retained one unresolved duty. The six
short reads cost 282 tokens each. The compact answer occupied 1,532
or 1,533 bytes, including a case where the first read was already at
sequence ten. The longest of these reads charged 13,688 metadata bytes.

Next I let the peer complete the handshake and withhold the stream.
The debug and optimized readers observed closure at 5,026.986 and
5,010.602 ms. Each advanced from connecting to backoff with one
reconnect, one gap and the original generation. No frames, events,
operations, active tasks or leaks appeared in the drained result.
Changing only the declared width yielded zero frames against three
in the matched control. The debug and optimized dashboards also agreed
on all 17 retained input variants. In one live browser subscription
the optimized build cleared the prior count in 187 ms and recovered
the verified zero in 200 ms with the ledger still at sequence 13.

The first new rollback test expected streaming after one frame.
The supervisor requires two contiguous observations. I corrected the
test to require both transitions. Two separate daemon library runs
on tree `a17ac1f5b` then passed all 548 cases. The supervisor clock
code was unchanged between these trials.

### Does an input refusal reach the operator?

At tree `52a75ba3f` I paired the [camera peer](../scripts/e2e/rc_site.py)
with an installed daemon. Giving the 160×128 recording a 192×128 declaration
broke RC-T32 before it could check the result. The peer insisted on PLAY.
The [daemon](../crates/fss-daemon/src/sensor_network.rs) already checks
dimensions in the session description and closes the connection before SETUP
on a mismatch. An independent 32×32 input declared as 160×128 failed in the
same part of the test.

The revised peer requires a complete DESCRIBE exchange for this refusal.
An earlier disconnect, a partial request or one more byte of SETUP fails.
An independent camera status read has to identify the right child, sensor
and retry. After shutdown the operator must see a historical gap, unknown
current activity, zero events and zero effects. The positive cases still
require PLAY, packet delivery and actual frames. The [runner](../scripts/e2e/rc_contract.py)
also runs the two native receiver tests for an early mismatch and a change
in the media stream itself. They check the disconnect reason and recovery.

| Fixed media, varied declaration | Model off | Model on |
|---|---:|---:|
| 160×128, declared 160×128 | 3 frames | 3 frames |
| 160×128, declared 192×128 | 0, closed after DESCRIBE | 0, closed after DESCRIBE |
| 160×128, dimensions omitted | 0, closed after DESCRIBE | 0, closed after DESCRIBE |

These are sample counts from the debug installation. Changing only the
sensor ID gave three frames. A 32×32 input with no dimensions supplied gave
five. All eight runs kept a final gap, refused the stale selector and drained
without a task or obligation left behind. The 32×32 result shows why one
positive example with omitted dimensions is insufficient to claim automatic
size discovery. The runner now compares the selected tree with both Python
drivers before recording an answer.

### Can the smallest real alert fit both budgets?

**Yes, for one specific incident.** At the 300-token request the installed
debug binaries from tree `52a75ba3f` kept the unknown activity, its native
evidence digest, the exposed alternative, the one open duty, the operator's
next read and the price of the full answer. I reconstructed both compact
documents independently in three fresh runs. The old 1,681-byte answer and
a new bounded refusal would both have failed this check.

| What the reader counted | After acceptance, seq 8 | After restart, seq 11 |
|---|---:|---:|
| Context fields priced by the public estimator | 1,126 B, 282 tokens | 1,126 B, 282 tokens |
| Serialized pack at 282 | 2,581 B | 2,581 B |
| Compression receipt at 282 | 4,616 B | 4,618 B |
| Full answer at 300, also the exact replay price | 38,542 B | 38,581 B |
| Compact JSON subject to the 1,536-byte limit | **1,532 B** | **1,533 B** |
| CLI with newline | 1,533 B | 1,534 B |
| MCP with transport wrapping | 1,750 B | 1,751 B |
| Metadata charged on the short read | 9,370 B in 12 attempts | 12,169 B in 15 attempts |

In bytes, the seven prices were 173 for the next read, 159 for the threatened input,
184 for coverage, 246 for the local effect, 123 for the summary, 143 for
the duty and 98 for the alternative. Sum first, then round up once per
four bytes. At 281 the response was `ERR-AGENT-CONTEXT-INCOMPLETE-001`.
Both transports rejected 301. With the same caller and root, the full replay
matched every byte. One byte less failed. Changing the caller failed.
The [receiver](../scripts/e2e/rc_standing.py) and [separate verifier](../scripts/e2e/rc_site.py)
bind these observations to the exact head and accepted receipt.

The [compact renderer](../crates/fss-cli/src/compact_envelope.rs) tries the
detailed form first. For an oversized, replayable, stateless answer with
one unobservable native gap, it can refer to the sample by full digest and
state what remains unknown. It preserves warnings, obligations and world
identities. Multiple gaps, a health conflict, calibration loss or an
exclusion rule out this substitution. The caller must still supply the same
root and principal even if [the replay quote](../crates/fss-cli/src/compact_replay.rs)
only lists the extra flags. The restarted response has three bytes of spare
space. A different site name or second risk can still require a priced refusal.
The public limit applies to the JSON document. An MCP client budgeting the
whole frame needs the larger transport count.

### Can the next operator trust the search results?

**Keep search advisory and check the source of each result.** The implementation
changed during this review. The installed reader for tree `1f1c123e7` uses
the durable search code at `b45f65860`. It replays the indexed event in the
[producer fixture](../crates/fss-cli/tests/rc_t85_live_search_memory.rs).
The ordinary standing-alert trial also finished, including one POST and no
resend. Its compact prices were unchanged. Its full Pulse cost 38,625 bytes
before restart and 38,664 after. That site had no live index. The notification
witness in the standing journal and a searchable event revision are different
records.

I stopped the test producer at `READY_PRE_CHECKPOINT`. The checkpoint and
remaining log contained 630 and 2,169 bytes. The read-only command
`fss search --root "$site" --query event --json` reported 2,799 bytes read
and found one event at sequence 3. I compared four private synthetic inputs
with independent copies containing that exact derived state. Within each pair
I verified the authority files before and after, the complete input anchor
apart from `searchGeneration` and the generation change itself. The positive
control had the same generation. These are consistency checks on isolated
fixtures. The deliberately stopped producer is separate from the complete
crash test.

| Canonical source | Sequence | Original result | With producer index | Verdict from search |
|---|---:|---|---|---|
| Producer, root `945fd476…` | 3 | Producer event | Producer event | `aligned` |
| Disconnected site, root `28b9b5d2…` | 3 | Empty | Producer event | `aligned` |
| Contradicted event, root `673ed1ff…` | 1 | Own event | Producer event | `aligned` |
| Restarted site, root `ffde32bd…` | 11 | Empty | Producer event | `lagging` |

None certified absence or authorized an effect. The sequence-3 answers
were identical as JSON even though the two roots differed. A check for
sequence equality alone would still admit the second row. The
[reader](../crates/fss-reference/src/live_search_memory.rs) compares a
watermark to a sequence. It needs to prove which prefix the derived rows
describe. Recheck this on [daemon open](../crates/fss-daemon/src/storage.rs)
as well as during a query. Otherwise later commits can extend a mismatched
copy. Withhold results on a missing proof. Retain an explicit lag diagnosis
when earlier history genuinely belongs to the site.

**Can a compact caller see the same warning?** At sequence 11 I compared
the ordinary site, a fresh copy with an empty search directory and another
with a partial checkpoint. I requested Pulse at 300 tokens and Brief at
1,024 through both the installed CLI and MCP. I replayed each compact result
with its exact quoted byte grant. Both transports returned matching documents.
All six replays recovered the full answer. In the latter four cases each
full answer had one search warning. Every compact answer had zero.

| Search state | Full Pulse | Full Brief | Compact Pulse / Brief | Orientation debit |
|---|---:|---:|---:|---|
| Absent | 38,664 | 57,104 | 1,533 / 2,766 | 12,169 bytes, 15 attempts |
| Lagging | 38,887 | 57,327 | 1,533 / 2,766 | 12,169 bytes, 15 attempts |
| Incomplete, classified corrupt | 38,992 | 57,432 | 1,533 / 2,766 | 12,169 bytes, 15 attempts |

The standalone search read charged 193 bytes on the last copy. The
[full renderer](../crates/fss-cli/src/orient_cmd/response.rs) reads the
index after [orientation](../crates/fss-cli/src/orient_cmd/orient_exec.rs)
copies the warnings used for the compact form. Price that work before
opening the files. Use the same verified inspection for both projections.
If the notice cannot fit, preserve the warning in a bounded refusal and
price the recovery. RC-92/T85 are open again. The existing restart records
also encode zero peak RSS and empty gaps as constants. Measure these
independently on the next run.

### Can a smaller Brief preserve the evidence?

**It depends on which allowance changed.** The old FSS-206 test took
the cost of a decision with two proposed checks, subtracted one token
and required a refusal. The [planner](../crates/fss-reference/src/agent_orient/voi_plan.rs)
can now choose less expensive checks on stateless reads. A smaller
request can buy a different decision. In a session with a fixed probe
allowance the same change to the context limit must still fail at one
below that decision's minimum.

I took the 17 files from the failing contradiction fixture, hashed them,
and asked two CLI builds for the same principal's full Brief. I checked
the default, 1, every integer from 800 through 1,201, 1,599 and 1,600 tokens
on each build. Here the price of a check is the estimated cost of
doing it. The bytes are the cost of *describing* the decision.

| Selected probes | Price to perform | Required context | Requests selecting this set on tree `783d5508b` |
|---|---:|---:|---|
| Explain and doctor | 900 + 120 tokens | 3,658 B, 915 tokens | 1,020 through 1,201, 1,599, 1,600 and the default |
| Explain | 900 tokens | 3,469 B, 868 tokens | 900 through 1,019 |
| Doctor | 120 tokens | 3,409 B, 853 tokens | 853 through 899 |

Follow and reorient remained available. The new reader refused 852
and every smaller limit tested with
`ERR-AGENT-CONTEXT-INCOMPLETE-001`. The old reader (`52a75ba3f`) refused
914 and accepted 915. At 914 the new plan shed the 189-byte doctor
item. At 867 the 249-byte explanation gave way to doctor. I recomputed
each successful pack price from its fields and compared the complete
world envelope, contradiction and at-risk evidence. The critical items
apart from the proposed actions matched at the minima. All 17 files
retained their digests.

The [revised test](../crates/fss-reference/tests/fss_206_situation_capsule_contract.rs)
requires the precise probe identities, rights, protected items and
failure below the new floor. It also holds the session allowance constant,
then verifies exact admission and refusal one below. Each surviving
critical item must cause verification to fail when removed. Changing
a suggestion never licenses dropping evidence.

**A higher limit can still fail.** I initially transferred the CLI's
probe transitions to the direct Rust test. That test failed at 904.
I isolated the two input differences and tried every integer from 800
to 1,201 in each of three library configurations on tree `0199cfbd6`.
The 17-file inventory matched the CLI fixture. Each of the 1,206 reads
either preserved its entire non-action critical set, world envelope,
contradiction and anchor or refused that exact limit.

| Inputs at a fixed deployment | Successful Brief requests within that range | Refused |
|---|---|---|
| Full doctor, advisory history unavailable | 890–899 and 905–1,201 | 800–889 and **900–904** |
| Full doctor, completed empty advisory scan | 844–1,201 | 800–843 |
| Fixed 1,600-token session grant with case and plan | 1,129–1,201 | 800–1,128 |

The first case retains a 182-byte warning about
[unavailable memory](../crates/fss-reference/src/agent_orient/trauma_guard.rs).
At 899 the planner suggests doctor. At 900 it selects the explanation
whose critical context costs 905. Until 905 the reader refuses to omit
the warning. With a completed empty advisory scan the corresponding
explanation needs 859. The CLI also uses a
[metadata-only custody check](../crates/fss-reference/src/agent_orient/reader.rs).
Its specific unverified-custody warning takes 197 bytes where the full
doctor's attention item takes 163. This accounts for the remaining
difference in the CLI prices. A client should use the price of the
specific reply and preserve the scope of both reads. Binary search over
different plans can miss an admissible answer.

### Why did the first resume advance an unchanged workspace?

The failure also surfaced in the mission and handoff tests. I
commissioned a new synthetic site for each view, opened a session,
wrote a handoff and resumed it twice in fresh processes. I compared
all eleven files outside the agent workspace before and after. Those
files and the public decision fingerprint agreed even when a resume
advanced the workspace revision.

| Build | Brief at 800 and 1,600 | Pulse at 300 |
|---|---|---|
| Before probe ranking, `52a75ba3f` | 0 → 0 → 0 → 0 | 0 → 0 → 0 → 0 |
| With ranking, `783d5508b` | **0 → 0 → 1 → 1** | 0 → 0 → 0 → 0 |
| With the actual session grant, `59882f785` | 0 → 0 → 0 → 0 | 0 → 0 → 0 → 0 |

[Opening](../crates/fss-reference/src/deployment_session.rs) used a
default capability set with doctor, then persisted a grant of thirteen
capabilities that excluded it. The first projection used the actual
grant. [Planning](../crates/fss-reference/src/deployment_session/plan.rs)
could repeat the mismatch. Both now price the checks against the
session's own grant. The store test compares the public decision, the
acknowledged fingerprint, the revision's situation digest and the
capabilities used to construct the plan. A genuine new ledger head
must still trigger a rebase. RC-135 and RC-T128 track both controls.

The first repaired build ran 3,850 tests across the two libraries,
the CLI session suite, both rehearsals and the probe planner. Two other
library cases were ignored. The same Cargo-built CLI reproduced all
three unchanged decisions in 511, 530 and 478 ms for Brief at 1,600,
Brief at 800 and Pulse at 300 respectively. Its version query marked
the build `unbound_diagnostic_only`. These tests exercise the behavior.
Packaging and source admission require separate checks.

### What changed across the later workspace runs?

All eight checks selected from the interrupted session passed on each of
these five source trees. All five workspace commands still exited 101.
The count of test failures alone conceals a change in the causes.

| Source tree | Test targets | Passed | Failed | Ignored | What the next run must distinguish |
|---|---:|---:|---:|---:|---|
| `fc40406cf` | 1,415 | 20,714 | 4 | 72 | Two latency checks, Git-only build receipt and the million-commit threshold |
| `52a75ba3f` | 1,415 | 20,718 | 5 | 72 | Same four plus my premature streaming assertion |
| `783d5508b` | 1,415 | 20,715 | 13 | 72 | Session rebase, GATE-115 and Brief, plus a fixture that ended before its route check |
| `10449fa35` | 1,416 | 20,719 | 13 | 72 | The route check passed. Opening 10,000 sessions took 25.136 ms against 10 ms |
| `1e7e0934f` | 1,416 | 20,720 | 13 | 72 | The session-scale case passed. A separate daemon scheduling test failed |

The [handoff](SESSION_HANDOFF_2026-12-22_REALITY_CHECK.json) names the
failed targets, the measured worker and reader experiments, and every
input revision. Do not sum these trials. The tests overlap. The check
and strict lint passes have different requirements. For example, on
`a17ac1f5b` all-target compilation succeeded. Clippy with warnings
denied reported 293 located errors, including two in
`fss-daemon/src/live_search.rs`. That library failure prevented some
dependants from running. The decrease from 331 reported diagnostics
on the earlier tree therefore cannot be credited as lint repairs.

### How to pick the next task

The first tracker snapshot after these retests has 67 review tasks under
`fss-rc-bridge-epic-tzu2o`, from suffix .203 through .269. The
[handoff](SESSION_HANDOFF_2026-12-22_REALITY_CHECK.json) includes the
export hash, 24 implementation and verification pairs, 18 separate
repairs and tests, and the review itself. New tests also attach to
previously existing work. There are 93 new blocking edges. The original
checklist, adverse evidence and earlier closure reasons matter when
repeating a closed case.

* For an operator, start with [one recoverable incident](#one-acceptance-test-for-the-first-operator-handoff).
  Keep the journal, protected alternatives and recording gap together.
* For an implementer, start with RC-104, RC-105, RC-106, RC-110 or RC-119
  if still available. Each had a ready, unassigned row in both views.
  These cover installed capability checks, compilation and lint,
  shutdown, test selection and live-reader latency.
* For verification, keep the independent tasks blocked on the actual
  repairs. In particular RC-T98 must retain the session, Brief, scale,
  source and installed-reader controls as well as the baseline failures.

At that snapshot `bv` proposed 260 items. Of those, 39 were in progress
and 31 were open epics outside the 190-item ready list. Nine of the 190
already had assignees. An independent topological sort of all 2,240
rows and 6,547 blocking edges found no cycle. `br` also reported zero
cycles including closed items. `bv` skipped its cycle calculation because
of graph size. Including informational links produces three older groups
with mutual paths, of sizes 2, 2 and 124. Membership was unchanged and
none of the review tasks joined them. Recheck the live owner and blockers
before pickup.

## December 18 · End-to-end workspace reality check and bridge plan

**Verdict: Keep `reference_implementation_unqualified` (`qualified = 0`).** At `HEAD 87a7b66b8` (`2026-12-13`) plus **1,399 uncommitted working-tree paths**, the workspace spans **29 crates**, **4,669 `.rs` files**, and **2,952,325 LOC** (`1,571,275` src / `1,381,050` test) with **0 `unsafe`**, **0 `tokio`**, and **0 `todo!()`/`unimplemented!()`**. Pure-Rust MP4/H.264 decode + `models/yolox-nano/yolox_nano.fmpk` inference (`1.22B` MACs/frame) runs offline end-to-end on [after-hours.mp4](../website/public/watch/night-digest/after-hours.mp4), all 46 multicall tools and all 14 `fss/1` operations over CLI and stdio `fss-mcp` are wired, and `fss capabilities --json` matches [website/public/capabilities.json](../website/public/capabilities.json) byte-for-byte (`67` implemented, `2` partial, `8` not implemented, `0` qualified).

Yet **0 of 25 Goals, 0 of 15 North-Star Scenarios, 0 of 14 Gates, 0 of 16 Qualification Lanes, 0 of 28 SLOs, and 0 of 29 Claims are qualified.** Despite `1,493 / 2,135` closed beads (`69.9%`) and `222 / 250` closed seed issues (`88.8%`; 26 of 28 remaining are in `WP-175`), **completing every existing open bead still would NOT close the vision gap** because 10 concrete architectural, integration, budget-conservation, and contract gaps had zero or wrong-approach bead coverage (`NO_BEAD`).

### Empirical verification snapshot (2026-12-18)

| Check | Live Observation | Implication |
|---|---|---|
| `scripts/qualify.sh --lane policy` | Policy (`1,189` JSON, `44` TOML, `3,713` IDs), schema (`213` schemas, `3,597` refs; `74` implemented / `159` declared-only constitution entries), SLO (`28` target / `0` achieved), and registry consistency passed. **`manifest-audit` failed** on `crates/fss-cli/tests/evaluation_cli.rs` & `crates/fss-reference/src/evaluation/tests.rs`; `netseal` degraded (`unshare -n` unavailable); `no clean Git source binding`. | Zero release-grade receipts can be minted while 1,399 dirty paths, 57 absent Git-indexed paths, and root `storage.sqlite3*` files persist (`RC-89`). |
| Real media + ML pipeline | `fss-file import` (64 segments, `absence_certifiable: false`) + `fss-infer package-detect` with `yolox_nano.fmpk` detected `person` (`0.7995`, `0.8239`) in `11.65s` debug (2 frames, `94.8 MB` RSS), `model_outputs: uncalibrated`. | Pure-Rust media/ML substrate is real, **but** `yolox_nano.fmpk` is the *only* trained neural model (`fss_activity_v1.fmpk` is 32×32 luma MSE; `fss_crop_verifier_v1.fmpk` uses handcrafted filter weights; 0/12 `MODELS.md` candidates admitted) (`RC-95`). |
| Agent protocol (`RC-79..88` recheck) | Compact Pulse (`1,467 B`) hydrated byte-for-byte to `33,407 B`, **but** still emits `"schema":"fss.agent_response_envelope.v1"` + unregistered `"wireProfile":"compact_pulse"` (`RC-80`). `session open --budget-tokens 800` → `handoff` → `resume` still showed `.budgets.requested.tokens = 1600` (`consumed: 1508`) while `payload.resourceState.available.tokens = 800` (`RC-84`). `standing_alerts.rs:1464` still lacks severity (`RC-83`). `export`/`ptz`/`delete` still refused (`RC-86/87/88`). `privacy-mask`/`evidence-hold`/`retention-policy` work in `fss_mcp/ops.rs:58` but were omitted from `additionalProperties: false` MCP schemas (`RC-91`, **resolved 2026-12-19 across all 4 surfaces via `RC-91`/`RC-T84`**). | Second-operator usability and strict schema compliance remain broken until `RC-79..88` close together (`RC-91`/`RC-T84` now closed). |
| Subsystem wiring & hardware audit | `fss-search` (`13.7K` LOC) has 0 callers in `fss-daemon`/`fss-reference` (`RC-92`). `fss-daemon/src/twin_handoff.rs` has 0 callers in `supervisor_tick.rs` (`RC-97`). `adapter_uvc_v4l2.rs:653-688` executes 0 V4L2 ioctls and echoes its own probe bytes (`RC-93`). `discovery/probes.rs:680,711` uses `std::thread::spawn` and `metrics.rs:443` / `boundaries.rs:325` use `std::thread::sleep` (`RC-94`). `fss-tuya` is CLI-only and remote authenticated `fss/1`/MCP is unimplemented (`RC-96`). `fss-codec-h265/src/params.rs:594` implements `Decoder::new_main10`, contradicting `capabilities.json` (`RC-98`). | Significant library investments are dead-isolated from live supervision, and UVC uses a structurally non-functional approach. |
| Budget & conservation accounting | Live test on Dec 18 binary (`session open --budget-tokens 800` → `handoff` → `resume` → `orient`) still showed `.budgets.requested.tokens = 1600` (`consumed: 1508`, `remaining: 92`) on resume while `payload.resourceState.available.tokens = 800`, and `orient` reported `requested: 800, consumed: 751, remaining: 49`. | Envelope view-cost accounting and durable session journal spend remain un-unified; needs affine double-entry conservation (`RC-90`). |

### Bridge architecture (Ambition Round 2 · Cross-plane coherence, cryptographic provenance & adversarial fault closure)

Closing the 10 untracked gaps piecemeal would leave the root causes intact: hand-duplicated contracts keep drifting, isolated subsystem libraries keep desynchronizing from `EvidenceDeltaBatch`, and ad-hoc working-tree edits keep breaking clean-snapshot qualification. Instead, the Dec 18 bridge enforces **four coupled closure planes** plus a **cross-plane retraction & provenance spine** so entire failure classes become structurally impossible:

1. **Plane A — Hermetic Source-to-Binary Provenance & Architectural Honesty (`RC-89`, `RC-98`):**
   - **Atomic Clean-Tree, Packaging & Binary Provenance Admission (`RC-89` / `RC-T82`):** Beyond reconciling the 1,399 dirty paths, 57 absent Git-indexed paths, and 4 root `storage.sqlite3*` artifacts, add a pre-qualification `tree_admission_check` that atomically proves `git diff --cached` = 0, `git diff` = 0, `git ls-files` == working-tree non-ignored inventory == `MANIFEST.sha256` == `package_cli.py` closure, and refuses root ephemeral SQLite/temp artifacts. Bind every built `fss`/`fss-daemon`/`fss-mcp` executable to an immutable compile-time provenance record (`git_tree_sha256`, `manifest_root_sha256`, `clean_tree: bool`) so a stale cached binary or dirty checkout can never claim a clean qualification receipt.
   - **Witness-Derived Capabilities, H.265 Main10 Pipeline & Sibling-Import Disposition (`RC-98` / `RC-T91`):** Wire existing `fss-codec-h265` `Decoder::new_main10` (10-bit 4:2:0) through ingest/daemon with explicit BT.2020/BT.709 bit-depth provenance and explicit fail-closed separation from unimplemented `h265_rext_422_444`; replace the hand-maintained string table in `fss_cmd.rs:950` with a mechanically derived capability manifest bound to executable feature/test/receipt witnesses (populating `proof_receipts` strictly from verified clean-tree artifacts); and resolve `franken_imports.json` (`frankensqlite` vs custom `fss-projection-store` / `fss-pack` / `fss-ledger`, where 43/48 imports remain un-admitted) via an explicit ADR + registry update.

2. **Plane B — Compile-Time Contract Closure, Affine Budget Conservation & Zero-Trust Remote Protocol (`RC-90`, `RC-91`, `RC-96`):**
   - **Affine Double-Entry Budget Conservation Monoid (`RC-90` / `RC-T83`):** Eliminate the live split between envelope `.budgets` (`1600/1508/92` on resume) and `payload.resourceState.available.tokens` (`800`) by introducing a single typed double-entry conservation ledger ($\text{granted} + \text{added} - \text{settled} - \text{reserved} = \text{available}$) enforced via Rust affine `#[must_use]` `BudgetReservation` tokens across `session open`, `resume`, `orient`, `follow`, `query`, and `hydrate`, with indivisible settlement under concurrent readers and explicit indeterminate-hold recording if a reservation drops before settlement.
   - **Zero-Drift Declarative Operation & Intent Compiler (`RC-91` / `RC-T84`):** Eliminate hand-maintained duplication between `fss_mcp/ops.rs`, `fss_mcp/control.rs`, `fss_mcp/server.rs`, `effect_cmd.rs`, and `schemas/*.json`. Drive `PlanIntent` (`alert`, `close`, `mission-bind`, `mission-assess`, `camera-supervision`, `privacy-mask`, `evidence-hold`, `retention-policy`, plus upcoming `export`/`ptz`/`delete`) from ONE exhaustive Rust enum + declarative JSON-schema emitter so omitting an implemented intent from `additionalProperties: false` MCP `inputSchema` becomes a compile-time failure; pair with automated positive + negative Draft 2020-12 corpus generation covering every intent and unknown-property rejection.
   - **Zero-Trust Pure-Rust TLS 1.3 Remote `fss/1` + MCP & `fss-tuya` Daemon Driver (`RC-96` / `RC-T89`):** Implement `agent_protocol_transport` and `mcp_remote_authenticated_transport` directly on FSS's pure-Rust RFC 8446 TLS 1.3 stack with mutual Ed25519/X.509 client authentication, macaroon/caveat-style per-session capability attenuation (strictly monotonic scope narrowing, never ambient escalation), replay-resistant request nonces + idempotency fences, bounded per-principal token/byte/concurrency rate limiters, explicit disconnect-mid-commit reconciliation (no blind retry), and immutable audit receipts; simultaneously promote `fss-tuya` from CLI-only (`fss-capture-tuya.rs:451`) into `fss-daemon/src/sensor_network/` under the same `Cx` capability, secret-vault, and tuple-quarantine contract as RTSP/ONVIF/TUTK.

3. **Plane C — Anchor-Coherent Live Cognitive Loop: `fss-search` + `fss-twin` + Pure Asupersync + Real V4L2 (`RC-92`, `RC-93`, `RC-94`, `RC-97`):**
   - **Live Anchor-Pinned `fss-search` Memory & Atomic Deletion Retraction (`RC-92` / `RC-T85`):** Connect `fss-search` (13.7K LOC) directly to `fss-daemon` (incremental indexing of committed `EvidenceDeltaBatch` rows with exact `search_high_water` matching `authority_anchor`) and `fss-reference/src/deployment_session/` (trauma-guarded context-pack retrieval on `orient`/`investigate`/`feedback`). Enforce a hard **Cross-Plane Retraction Invariant**: any privacy mask update, revocation, or deletion tombstone atomically retracts affected chunks, embeddings, and memory summaries *before* deletion completion can be certified, and a crash cut mid-retraction recovers deterministically from the ledger anchor.
   - **Live Daemon 3D Twin Handoff, Calibration Invalidation & Neutral Asset Bridge (`RC-97` / `RC-T90`):** Wire `fss-daemon/src/twin_handoff.rs` into `supervisor_tick.rs` under strict per-tick CPU/memory budgets (`≤ 15 ms` p95 per tick on release-edge), emitting anchor-pinned next-camera visibility/arrival predictions with explicit calibration-generation and deletion invalidation whenever a camera moves, loses custody, or drops out; pair with a deterministic pure-Rust glTF 2.0 / OBJ → `FSSTWIN1` offline geometry compiler (keeping `.blend` authoring strictly offline) with watertight/coordinate-handedness validation.
   - **Audited Safe Linux V4L2/UVC Kernel Boundary (`RC-93` / `RC-T86`):** Replace the zero-ioctl FIFO stub in `adapter_uvc_v4l2.rs:653-688` without weakening `#![forbid(unsafe_code)]` in any FSS crate by formalizing `DEP-V4L2-001` over the already-allowlisted `[fundamental]` `nix` crate's safe typed ioctl/poll abstractions (`VIDIOC_QUERYCAP`, `VIDIOC_ENUM_FMT`, `VIDIOC_S_FMT`, `VIDIOC_REQBUFS`, `VIDIOC_QBUF`/`DQBUF`, `VIDIOC_STREAMON`/`OFF`), bounded ring-buffer frame-size ceilings, corrupted MJPEG/YUYV quarantine, per-frame `CLOCK_MONOTONIC` vs `CLOCK_REALTIME` skew witnesses (`EvidenceInterval`), deterministic `ENODEV` unplug → `CoverageGap` transitions, and loopback/fixture differential verification — explicitly blocking `RC-76` until this safe kernel boundary lands.
   - **100% Asupersync Region Purity & Mechanical Thread-Ban (`RC-94` / `RC-T87`):** Replace both `std::thread::spawn` calls in `discovery/probes.rs:680,711` and every production `std::thread::sleep` (`metrics.rs:443-446`, `boundaries.rs:325-352`, `effect_cmd.rs:2197`, `alert_effect/runtime.rs:131`, `follow_cmd/wait.rs:77`, `fss-capture-tuya.rs:334`) with region-owned `asupersync` tasks and `CxTimerBoundary`, lock the ban permanently via `clippy.toml` `disallowed-methods` + `asupersync_concurrency_guard.py`, and prove quiescence/drain under `LabRuntime` cancellation injection.

4. **Plane D — Orthogonal Cross-Architecture Perception, Release Performance & Calibrated Qualification (`RC-95` / `RC-T88`):**
   - **Second Genuinely Trained, Orthogonal-Failure-Domain `.fmpk` Verifier & Release Throughput Budget (`RC-95` / `RC-T88`):** Replace reliance on handcrafted filter weights (`fss_crop_verifier_v1.fmpk`) and pixel-MSE (`fss_activity_v1.fmpk`) for security claims by importing, verifying, and benchmarking at least one genuinely trained, architecturally distinct open-weight detector/verifier package (e.g., transformer/DETR-family or distinct-backbone verifier trained on a non-identical corpus) into `fss.model_ir.v2`, with `OptimizedQuantGraph` INT8/INT4 `portable_simd` acceleration verified to exact tolerance against `ScalarExecutor`, release-edge latency/memory profiling toward `SLO-DETECT-001` (`≤ 1.5 s` p95 via ROI-gated cascade), calibrated fusion in `fss-fusion`, and explicit shared-failure-domain separation from `yolox_nano.fmpk` (`INV-055`).

### Mathematical & formal systems foundations (Ambition Round 3 · Provable invariants by construction)

To avoid shipping merely "better-wired plumbing" that re-drifts under 24/7 operation and concurrent agents, the Dec 18 bridge grounds its four planes in six exact mathematical structures that make the failure modes observed on Dec 17–18 **algebraically unrepresentable**:

1. **DBSP $\mathcal{Z}$-Set Bilinear Differentiation for Live Search, Twin & Graph Views (`RC-92`, `RC-97`, `fss-graph-algorithms`):**
   Model live `fss-search` postings/memories, `fss-twin` 3D world tracks, and `fss-graph-algorithms` visibility/cut projections as abelian groups of $\mathcal{Z}$-sets ($A: K \to \mathbb{Z}$) maintained incrementally over the single ordered `EvidenceDeltaBatch` stream via $\mathcal{D}(S)_t = S_t - S_{t-1}$ and $\mathcal{I}(\Delta)_t = \sum_{i \le t} \Delta_i$. Every privacy-mask tightening, revocation, or deletion tombstone emits an exact negative-weight ($-1$) retraction delta. Because $\mathcal{I}(\mathcal{D}(Q(S))) = Q(S)$ is an algebraic identity, live incremental maintenance runs in amortized $O(|\Delta|)$ per tick while emitting a periodic **differential equivalence witness** against cold full recomputation — making stale search hits, ghost deleted memories, or un-retracted twin forecasts provably detectable and impossible to hide.
2. **Anytime-Valid Betting E-Processes (Ville's Inequality) + Mondrian Conformal Calibration (`RC-95`, `RC-81/82`):**
   Static score thresholds suffer optional-stopping false-alert inflation under continuous 24/7 multi-camera streaming and fail silently on dark/occluded/rainy slices. Layer **Mondrian conformal calibration** stratified by environmental/sensor failure-domain slices ($\sigma \in \{\text{day}, \text{night}, \text{occluded}, \text{wildlife}, \text{weather}\}$, guaranteeing finite-sample marginal validity per slice without parametric assumptions) beneath **Ramdas/Shafer/Vovk multiplicative betting e-processes** $M_t = \prod_{i=1}^t (1 + \lambda_i(e_i - 1))$ combining `yolox_nano.fmpk` with the orthogonal `RC-95` trained verifier. By **Ville's inequality**, $\mathbb{P}_{H_0}(\exists t \ge 1: M_t \ge 1/\alpha) \le \alpha$ holds uniformly across arbitrary stopping times, bounding property-day false alerts even under continuous peeking while preserving cross-architecture failure-domain independence (`INV-055`).
3. **Idempotent Half-Open Interval Semilattice + Exact Interval-Arithmetic TTD & Binomial Enclosures (`RC-95`, `RC-81/82`):**
   Represent eligible exposure on a witnessed property clock as a half-open integer interval union in an idempotent join-semilattice $(\mathcal{I}, \cup)$ keyed by `(property_id, zone_id)` via an $O(n \log n)$ endpoint sweep — making duplicate clip-alias or overlapping-camera exposure inflation algebraically impossible ($I \cup I = I$). Retain signed interval-arithmetic detection latency $[d_0 - a_1, d_1 - a_0]$ from independently witnessed detectability onset $[a_0, a_1]$, preserve unmatched observable threats as Kaplan–Meier right-censored observations, and bound zero-miss slices with exact Clopper–Pearson / Blaker binomial confidence enclosures.
4. **Affine Double-Entry Conservation Monoid for Budgets & Capability Attenuation (`RC-84`, `RC-91`, `RC-96`):**
   Enforce exact conservation ($\text{granted} + \text{added} - \text{settled} - \text{reserved} = \text{available}$) across per-view admission, cumulative spend, hydration, and remote TLS sessions using Rust affine `#[must_use]` reservation tokens (`BudgetReservation` must terminate in `settle()` or `release()`; drop without terminalization writes an explicit indeterminate hold). For remote `fss/1` + MCP (`RC-96`), model delegated session rights as a **monotonic caveat/attenuation lattice** where derived tokens can only intersect ($\sqsubseteq$) parent capabilities, never amplify them.
5. **Mazurkiewicz-Trace DPOR over Pure Asupersync `LabRuntime` (`RC-94`, `RC-92`, `RC-96`, `RC-97`):**
   Once `RC-94` eradicates all `std::thread::spawn` and ambient `std::thread::sleep` via `clippy.toml` `disallowed-methods`, every cross-plane interaction (camera unplug/reconnect, V4L2 `ENODEV`, mid-flight privacy revocation, deletion hold, standing-alert cooldown saturation, remote TLS disconnect mid-commit) executes deterministically inside `asupersync` `LabRuntime`. Explore all non-commuting interleavings via **Dynamic Partial-Order Reduction (DPOR)**, pruning equivalent traces *only* with an explicit state-and-output commutation witness so no race on shared locks, budgets, or outbox admissions can hide in untested schedules.
6. **Compile-Time Functor & Merkle Quotient Closure for Schemas, Intents & Capabilities (`RC-89`, `RC-91`, `RC-98`):**
   Treat `PlanIntent`, `AgentOperation`, CLI flags, MCP Draft 2020-12 `inputSchema`s, and the 213-schema reference graph as one **content-addressed quotient DAG** (collapsing host-alias drifts into exact SHA-256 resource bindings) compiled by a single Rust declarative registry macro so handler–schema mismatch is a compile error, while every binary embeds its build-time Merkle provenance (`git_tree_sha256`, `manifest_root_sha256`, `schema_bundle_sha256`, `clean_tree`) into `fss capabilities --json`.

### Alien-Artifact & Alien-Graveyard Supercharged Uplift (Ambition Round 4 · EV-gated compiled contracts, fallback triggers & galaxy-brain cards)

Grounded directly in `/data/projects/alien_cs_graveyard/alien_cs_graveyard.md` and `alien-artifact-coding` (`03-SHEAF-TOPOLOGY-OBSTRUCTIONS.md`, `11-COMPOSITIONAL-LATENCY-ALGEBRAS.md`, `02-CONFORMAL-RISK-ADVANCED.md`, `25-COMPOSITION-COMPATIBILITY-MATRIX.md`), the six highest-EV breakthroughs (`EV = (Impact × Confidence × Reuse) / (Effort × Friction) ≥ 2.0`, all **Tier S**) compile directly into auditable Rust runtime artifacts with deterministic conservative fallbacks and zero `#![forbid(unsafe_code)]` relaxation:

| # | Alien Primitive (Graveyard / Math Family) | Bridge Target | EV (Tier) | Relevance | Baseline Comparator | Compiled Runtime Artifact | Fallback Trigger & Safe Mode |
|---|---|---|---|---|---|---|---|
| **A1** | **Sheaf Overlap Consistency & $H^1$ Obstruction Ledger** (`03-SHEAF`) + **§5.1 Typestate / §6.13 Choreographic Intent Compiler** | `RC-91`, `RC-89`, `RC-98` | **31.25** (S) | **4.85/5** | Hand-duplicated JSON schemas, `fss_cmd.rs` static array, `verify_agent_reply.py` alias hacks | `sheaf_audit` cover $\{U_1..U_6\}$ + 1-cocycle witness `(U_i, U_j, key, digest_i, digest_j)` + compile-time `PlanIntent` functor | Any non-zero $H^1$ cocycle fails `QL-POLICY-001` / compilation closed; refuses capability promotion |
| **A2** | **§8.12 Escrow Bounded-Counter CRDTs** + **§5.3 Affine `#[must_use]` Types** | `RC-90`, `RC-84`, `RC-96` | **20.83** (S) | **4.75/5** | Un-unified per-view `.budgets` vs journal `resourceState` + racy check-then-act | `EscrowLedger` sub-grants + affine `BudgetReservation` (`settle`/`release`/`mark_indeterminate`) + `conservation_residual == 0` check | On escrow exhaustion or torn journal: deterministic single-writer synchronous journal fence; drop-without-dispose emits indeterminate hold |
| **A3** | **§6.20 Deterministic Simulation Testing (`LabRuntime` DPOR)** + **§3.10 Hindsight Minimal Nondeterminism Logging** + **§6.15 Hierarchical Delta Debugging** | `RC-94`, `RC-93` | **20.83** (S) | **4.70/5** | Ad-hoc `std::thread::spawn`/`sleep` + unshrunk flaky schedules | `clippy.toml` `disallowed-methods` + `HindsightLog` (clock pairs, recv lens, timer ticks) + DPOR commutation witnesses + automatic trace shrinker | On DPOR state-space cap hit: report `exhausted_unresolved` (never false pass) and fall back to bounded canonical sequential replay |
| **A4** | **§8.9 Signed Provenance Semirings ($\mathbb{Z}[X]$ Why/How Polynomials)** + **§6.1 DBSP $\mathcal{Z}$-Set Bilinear Differentiation** | `RC-92`, `RC-97`, `RC-88` | **16.67** (S) | **4.65/5** | Isolated `fss-search` / dead `twin_handoff.rs` + ad-hoc deletion scans | Semiring-annotated `ZSet` postings/tracks ($p_1 \cdot p_2 + p_3$); instant $O(\lvert P\rvert)$ `explain --what-if` ($x \mapsto 0$); exact $-1$ retraction + differential witness | If incremental $\neq$ cold witness or polynomial degree exceeds cap: degrade to full cold ledger recomputation and refuse deletion completion until clean |
| **A5** | **§3.6 Object-Capability Security (OCap Monotonic Caveat Lattice)** + **§5.2 / §5.12 Session-Typed RPC** | `RC-96`, `RC-86/87/88` | **16.67** (S) | **4.60/5** | Stdio-only unauthenticated `--principal` audit label | Ed25519 signed monotonic caveat chain ($\text{child} \sqsubseteq \text{parent}$) + typestate RPC (`Unauth → Auth → Session → Prepared → Committed → Reconciled`) | On cert/caveat expiry, nonce replay, or mid-commit TCP reset: fail closed into `ReconcileRequired`; never auto-retry consequential effects |
| **A6** | **Min-Plus / Tropical Network-Calculus Latency Algebras** (`11-LATENCY`) + **§6.6 Certified E-Graphs / §6.14 Translation Validation** + **§0.18 Betting E-Processes (Ville) & Mondrian Conformal Risk** | `RC-95`, `RC-97`, `RC-81/82` | **13.33 / 12.50** (S) | **4.55/5** | Uncalibrated `yolox_nano` + handcrafted `fss_crop_verifier` + static heuristic thresholds | Composed service curve $\beta_{\text{tot}} = \beta_{\text{cap}} \otimes \beta_{\text{dec}} \otimes \beta_{\text{det}} \otimes \beta_{\text{ver}} \otimes \beta_{\text{twin}}$ + `stage_envelopes.json` + translation-validated SIMD fusion + Mondrian betting martingale $M_t$ | If e-process detects latency/conformal shift or budget overrun: drop to conservative fixed-cap degradation ladder (`skip twin → ROI-only → scalar reference`) and keep `quality_claim: none` until held-out pass |
| **A7** | **§8.1 Leapfrog Triejoin (Worst-Case Optimal AGM-Bound Joins)** + **§7.14 Roaring Bitmaps** (Ambition Round 5) | `RC-100` / `RC-T93` | **16.67** (S) | **4.65/5** | Quadratic/cubic nested-loop / binary hash joins on multi-camera `(sensor, time, track, zone, failure_domain)` queries | Pure-Rust `LeapfrogJoin` sorted-trie iterators + galloping seek + Roaring time/zone masks with `GraphAlgorithmWitness` complexity counters | On trie-size/memory cap hit or non-conjunctive query: fall back to deterministic canonical hash/sort-merge oracle; never reorder CGSE tie-breaks |
| **A8** | **Monotone Submodular VOI Maximization over Partition Matroids** (`27-SUBMODULAR`) + **Lagrangian Primal-Dual Shadow Pricing** (`26-CONVEX-DUALITY`) (Ambition Round 5) | `RC-101` / `RC-T94` | **16.67** (S) | **4.75/5** | Ad-hoc greedy probe ranking without multidimensional cost/optimality bounds | Lazy-accelerated submodular greedy + matroid independence oracle + Lagrangian dual upper bound (`(1 - e^{-c})/c` approx certificate + shadow-price table $\lambda^*$) | If submodularity audit fails or LP relaxation infeasible: fall back to deterministic cost-sorted safe conservative probe + explicit `dual_gap_unknown` flag |
| **A9** | **Wasserstein-$W_1$ DRO + CVaR Tail-Risk Control** (`10-TAIL-RISK`) + **Pearl Structural Causal Models / Do-Calculus** (`21-CAUSAL-SCM`) (Ambition Round 5) | `RC-102` / `RC-T95` | **16.67** (S) | **4.70/5** | Point-estimate expected-loss ranking that drops rare high-loss worlds; correlational `what-if` explanations | `DroWorldEnvelope` ($\sup_{Q \in B_\varepsilon(\hat{P})} \mathbb{E}_Q[L] + \text{CVaR}_\alpha$) + SCM abduction-action-prediction `do(X=x)` engine over `d_separation` DAG + Rosenbaum/E-value confounding bounds | If DRO radius confidence degrades or causal effect is non-identifiable: fail closed out of `robust` into `conditional`/`probe` and emit `non_identifiable_confounder` witness |
| **A10** | **§3.13 Share-Nothing Cache-Padded SPSC Frame Ring** + **§7.9 Slab Arena (`Arc<MaskedFrameView>`)** + **§1.4 Local Reconstruction Codes (LRC) over RaptorQ** (Ambition Round 5) | `RC-103` / `RC-T96` | **16.67** (S) | **4.60/5** | Per-frame heap allocations/copies across decode→mask→SSE→detect + full-stripe archive repair reads | Zero-`unsafe` pre-allocated slab pool + `CachePadded` SPSC frame ring (privacy mask applied BEFORE publication) + LRC local-parity groups backed by `fss-object` GF(256) RaptorQ | On slab pressure: shed live-preview/optional verifier drops via registered degradation ladder (never drop custody); on multi-failure exceeding LRC local group: fall back seamlessly to global RaptorQ symbols |

#### Composition & Timescale-Separation Contract (Zero Controller Interference)
Combining A1–A10 requires strict timescale separation and non-interference proofs (`25-COMPOSITION-COMPATIBILITY-MATRIX.md`):
- **Compile / Admission time (static):** **A1** (Sheaf + Choreographic compiler) and **A6-fusion** (E-Graph translation validation) produce immutable verified artifacts with zero runtime feedback loop.
- **Per-frame (µs–ms fast path):** **A6-tropical** (min-plus delay/backlog monitor) governs admission into decode/detect/verify; never mutates statistical calibration weights.
- **Per-tick (10–100 ms):** **A4** (DBSP $\mathbb{Z}[X]$ search + twin updates) runs strictly under a capped tick budget subordinate to ingest/alert priority; budget overrun sheds twin ticks cleanly without starving capture.
- **Per-episode / streaming window (1–60 s):** **A6-statistical** (Mondrian conformal + Ville betting e-process) aggregates calibrated evidence across orthogonal models/cameras without touching per-frame resource controllers.
- **Per-session / control plane (event-driven):** **A2** (Escrow affine budget monoid) and **A5** (OCap + Session-Typed TLS RPC) govern agent authority/spend independently of media scheduling; verified together under **A3** (`LabRuntime` DPOR + Hindsight replay).

#### Galaxy-Brain Transparency Cards (Inspectable Math for Operators & Agents)

1. **Card A2 — Escrow Affine Conservation Monoid (`RC-90`):**
   - **Equation:** $A(d,e) = G(d,e) + \Delta^+(d,e) - \sum_{j \in S} c_j(d,e) - \sum_{k \in R} r_k(d,e) \ge 0$, with $\text{residual} = 0$.
   - **Substituted (Dec 18 bug fixed):** $G=800$, `open` settles $c_1=754$ or records separate `call_reconstruction_cost=754` against non-debiting view quote while `H0` reserves $r_1=5000$ (refused cleanly when $A < 5000$); `resume` NEVER inflates $G \to 1600$.
   - **Plain-English intuition:** Every token is tracked like double-entry bank money; a `#[must_use]` reservation check cannot vanish without either clearing, voiding, or flagging an unresolved hold.
   - **Assumptions:** Single monotonic journal sequence per deployment root; fsync durability on reservation/settlement commits.
   - **What would change the decision:** Torn journal tail or host clock regression → fail closed with `ERR-AGENT-SESSION-STORE-INVALID-001` and require explicit reconciliation.

2. **Card A4 — Signed Provenance Semiring $\mathbb{Z}[X]$ (`RC-92`, `RC-97`):**
   - **Equation:** $\text{Prov}(t) = \sum_{i} w_i \prod_{e \in D_i} x_e \in \mathbb{Z}[X]$; counterfactual/deletion of $x_k$ evaluates $\left.\text{Prov}(t)\right|_{x_k = 0}$.
   - **Substituted:** Event search hit with $\text{Prov} = 1\cdot x_{\text{cam1}}\cdot x_{\text{yolox}} + 1\cdot x_{\text{cam2}}\cdot x_{\text{ver2}}$; deleting `cam1` sets $x_{\text{cam1}}=0 \Rightarrow \text{Prov} = x_{\text{cam2}}\cdot x_{\text{ver2}} \neq 0$ (survives on independent source), whereas deleting both sets $\text{Prov}=0$ (provably retracted!).
   - **Plain-English intuition:** Every search hit, memory, and twin forecast remembers the exact recipe of cameras and models that produced it, so deleting a camera or asking "what if camera 1 lied?" is instant algebra.
   - **Assumptions:** Bounded derivation depth/monomial cap (overflow degrades cleanly to exact cold ledger recomputation).
   - **What would change the decision:** Any shared indeterminate $x_{\text{shared}}$ appearing in every monomial immediately flags a shared failure domain (`INV-055`) and blocks independent-corroboration claims.

3. **Card A6 — Tropical Latency Composition & Ville E-Process (`RC-95`, `RC-97`):**
   - **Equations:** $D_{\max} \le \sup_{t \ge 0} \inf \{d \ge 0 : \alpha(t) \le (\beta_{\text{cap}} \otimes \beta_{\text{dec}} \otimes \beta_{\text{det}} \otimes \beta_{\text{ver}})(t+d)\}$ and $M_t = \prod_{i=1}^t (1 + \lambda_i(e_i - 1))$ with $\mathbb{P}_{H_0}(\exists t : M_t \ge 1/\alpha) \le \alpha$.
   - **Substituted:** Target `SLO-DETECT-001` $D_{\max} \le 1500\,\text{ms}$ with $\alpha_{\text{FA}} = 0.05/\text{property-day} \Rightarrow$ alert threshold $1/\alpha = 20$ on $M_t$ across calibrated Mondrian slices; if `release-edge` stage curve violates $D_{\max}$, tropical guard sheds optional twin/full-frame passes before breaching 1,500 ms.
   - **Plain-English intuition:** Min-plus convolution adds worst-case delays across pipeline stages so we know *before* shipping whether the 1.5s SLO can hold; the betting martingale lets us monitor 24/7 forever without peeking-induced false alarms.
   - **Assumptions:** Calibrated null e-values on held-out property-disjoint corpus (`RC-T43`); piecewise-linear arrival envelope $\alpha(t) = \sigma + \rho t$ monitored online for burst violations.
   - **What would change the decision:** Distribution shift (e.g., sudden fog/rain breaking Mondrian coverage) triggers BOCPD/conformal drift alarm and degrades to conservative abstention.

4. **Card A7 — Worst-Case Optimal Leapfrog Triejoin + Roaring Bitmaps (`RC-100`):**
   - **Equation:** $|\text{Join}(R_1, \dots, R_m)| \le \prod_j |R_j|^{x_j^*}$ (AGM bound via fractional edge cover $x^*$), with leapfrog galloping complexity $O(\text{AGM} \cdot \log N)$.
   - **Substituted:** 5-way multi-camera join `(sensor, time_bucket, tracklet, spatial_zone, failure_domain)` collapses from $O(N^2)$ hash-join intermediate blowup to $O(\text{AGM} \log N)$ with Roaring-compressed time/zone intersections (`SLO-QUERY-001 ≤ 100 ms`).
   - **Plain-English intuition:** Instead of joining two huge camera tables and filtering later, all tables leapfrog together variable-by-variable so dead combinations are skipped before ever being allocated.
   - **Assumptions:** Pre-sorted canonical key tries pinned to one `authority_anchor` (CGSE tie-break preserved).
   - **What would change the decision:** Non-conjunctive predicate or trie memory cap exceeded → deterministic fallback to canonical sort-merge oracle with identical output digest.

5. **Card A8 — Submodular VOI + Lagrangian Primal-Dual Shadow Pricing (`RC-101`):**
   - **Equation:** $\max_{S \in \mathcal{I},\; c^\top \mathbf{1}_S \le B} f_{\text{VOI}}(S)$ with dual upper bound $d(\lambda) = \max_{S \in \mathcal{I}} (f_{\text{VOI}}(S) - \lambda^\top c(S)) + \lambda^\top B \ge f(S^*)$, certifying $f(S_{\text{greedy}}) \ge \frac{1 - e^{-c_f}}{c_f} f(S^*)$.
   - **Substituted:** Under 800 tokens + 1.5s latency + 50mJ energy (`NS-10`/`NS-15`), shadow price $\lambda_{\text{token}}^*$ prices each extra H2 crop vs verifier call and stops when marginal VOI drops below $\lambda^\top c$.
   - **Plain-English intuition:** Picks the cheapest camera/crop/model probe that collapses the most uncertainty per token and joule, and proves mathematically how close to optimal the choice is.
   - **Assumptions:** Monotone submodular expected decision-loss reduction verified by empirical diminishing-returns audit ($f(A \cup \{e\}) - f(A) \ge f(B \cup \{e\}) - f(B)$).
   - **What would change the decision:** Repricing a probe or revoking a sensor right shifts the partition matroid $\mathcal{I}$ and shadow prices $\lambda^*$, deterministically flipping the chosen legal action or abstention.

6. **Card A9 — Wasserstein DRO + CVaR Tail Risk & Pearl Do-Calculus (`RC-102`):**
   - **Equation:** $R_{\text{DRO}}(a) = \sup_{Q \in B_\varepsilon(\hat{P})} \mathbb{E}_Q[L(a, W)]$, requiring $R_{\text{DRO}}(a) \le L_{\text{budget}}$ AND $\text{CVaR}_\alpha(L(a, W)) \le \tau$ for `robust` classification; causal counterfactual $Y_x(u)$ via abduction–action–prediction over `d_separation` DAG with backdoor set $Z$: $P(Y \mid \text{do}(X)) = \sum_z P(Y \mid X, Z=z)P(Z=z)$.
   - **Substituted:** A crawling intruder world with $\hat{p}=0.02$ and loss $L=1000$ under radius $\varepsilon=0.05$ raises worst-case expected loss to $\ge 70 > L_{\text{budget}}$, blocking premature `dismiss` from being labeled `robust` even when top-1 score is benign!
   - **Plain-English intuition:** Rare catastrophic intruder scenarios cannot be washed out by a noisy score; `explain --what-if` simulates genuine physical interventions (`do(camera_1_occluded)`) instead of fooled correlations.
   - **Assumptions:** Explicit Wasserstein ambiguity radius $\varepsilon$ calibrated from observed drift + acyclic causal DAG with named unmeasured confounders (E-value sensitivity bound).
   - **What would change the decision:** Unblocked backdoor confounder → emits `non_identifiable_confounder` witness and downgrades `robust` to `probe` / `conditional`.

7. **Card A10 — Zero-Copy Slab SPSC Ring + LRC Tiered RaptorQ Repair (`RC-103`):**
   - **Equation:** Per-frame heap allocations $= 0$ on hot path (pre-allocated slab $S$ + `CachePadded` SPSC ring of capacity $K$); LRC single-chunk repair I/O $= r \ll k$ local parity symbols vs $k$ full-stripe RaptorQ reads.
   - **Substituted:** 1080p YCbCr420 frame (~3.1 MB) decoded once into slab slot, privacy-masked in-place before `Arc<MaskedFrameView>` publication to live SSE + YOLOX + verifier (0 copies, 0 raw pixel leaks); single lost archive chunk repairs in $r=4$ local reads instead of $k=16$ global reads.
   - **Plain-English intuition:** Every frame is written once into a locked-size buffer pool, masked before anyone else can see it, and archived so small bit-rot fixes itself cheaply while major outages still recover via RaptorQ.
   - **Assumptions:** Bounded frame size $\le$ slab slot ceiling (oversized frames quarantined cleanly); single-producer/single-consumer ownership per camera ingest channel.
   - **What would change the decision:** Slab exhaustion triggers registered degradation ladder (drop live preview/optional verifier, never canonical custody); >1 simultaneous local chunk failure falls back seamlessly to global RaptorQ repair.

### Cross-plane adversarial verification matrix (Zero-mock E2E + structured JSONL telemetry)

Every companion proof (`RC-T82`–`RC-T91`) must execute against real binaries/crates (no mock short-circuits), emit structured JSONL logs (`timestamp_ns`, `plane`, `anchor_seq`, `capability_id`, `artifact_digest`, `decision_fingerprint`, `elapsed_us`, `rss_kb`), and inject **at least four failure modes**: (1) cancellation/disconnect mid-operation, (2) crash/SIGKILL cut + cold restart, (3) mid-flight revocation/deletion/hold, and (4) valid-but-unrelated proof/input substitution.

| Impl / Proof | Priority · Size | Vision Goals & Gates | Gap Category | Concrete Bridge Target |
|---|---|---|---|---|
| `RC-89` / `RC-T82` | P0 · M | `GOAL-012/017`, `GATE-120` | Release / Integration (`NO_BEAD`) | Reconcile 1,399 dirty paths, 57 absent indexed paths, root `storage.sqlite3*` junk; enforce atomic clean-tree + `MANIFEST.sha256` + packaging + compile-time binary provenance before any qualification receipt. |
| `RC-90` / `RC-T83` | P0 · L | `GOAL-011/020/022/023`, `NS-11/14`, `GATE-115` | Contract / Implementation (`NO_BEAD`) | Affine double-entry budget conservation monoid (`BudgetReservation` RAII) unifying envelope `.budgets` with `resourceState.available.tokens` across open/resume/orient/follow/hydrate & concurrent readers. |
| `RC-91` / `RC-T84` | P0 · M | `GOAL-011/019/024`, `GATE-110/115` | **CLOSED & VERIFIED (2026-12-19)** | Single-source exhaustive `PlanIntentId`/`CommitIntentId` enum unifying all 4 surfaces (CLI `fss plan`/`commit`, MCP compact `<=12 KiB`, MCP full `--inline-schemas`, and universal `fss/1` `envelope_dispatch`) covering `privacy-mask`, `evidence-hold`, `retention-policy`, and `camera-supervision`, plus `investigate` `probe-detect`/`probe-corroborate` compact/full parity. |
| `RC-92` / `RC-T85` | P1 · L | `GOAL-015/022/025`, `NS-13`, `GATE-115` | Integration (`NO_BEAD`) | Anchor-pinned live `fss-search` indexing + trauma-guarded memory retrieval wired into `fss-daemon` & `fss-reference` with crash-safe atomic deletion retraction. |
| `RC-93` / `RC-T86` | P1 · L | `GOAL-001/002`, `GATE-020` | Design (`WRONG_APPROACH`, `NO_BEAD`) | Safe Linux V4L2/UVC kernel ioctl boundary (`DEP-V4L2-001` via allowlisted `nix`), clock-skew witness, `ENODEV` gap transition, replacing zero-ioctl `adapter_uvc_v4l2.rs` before `RC-76`. |
| `RC-94` / `RC-T87` | P1 · M | `GOAL-008/012/014`, `GATE-010/115` | Design / Compliance (`NO_BEAD`) | Eradicate all remaining `std::thread::spawn` and production `std::thread::sleep` into Asupersync regions/`CxTimerBoundary` + permanent `clippy.toml` `disallowed-methods` ban + `LabRuntime` drain proofs. |
| `RC-95` / `RC-T88` | P0 · XL | `GOAL-005/018`, `NS-1/2`, `GATE-050/080` | Vision / Quality (`NO_BEAD`) | Admit a second genuinely trained, architecturally orthogonal `.fmpk` verifier beyond `yolox_nano.fmpk` with INT8/INT4 SIMD parity, release latency profiling, calibrated fusion, and `INV-055` domain separation. |
| `RC-96` / `RC-T89` | P1 · L | `GOAL-001/016`, `GATE-030/110` | Vision / Integration (`NO_BEAD`) | Pure-Rust TLS 1.3 mutually authenticated remote `fss/1` + MCP transport with monotonic capability attenuation & disconnect reconciliation + `fss-tuya` live `fss-daemon` integration. |
| `RC-97` / `RC-T90` | P1 · L | `GOAL-004`, `NS-5`, `GATE-070` | Integration (`NO_BEAD`) | Wire `fss-daemon/src/twin_handoff.rs` into `supervisor_tick.rs` with live calibration/deletion invalidation + pure-Rust glTF 2.0/OBJ → `FSSTWIN1` offline geometry compiler. |
| `RC-98` / `RC-T91` | P2 · M | `GOAL-013`, `GATE-040` | Truth / Documentation (`NO_BEAD`) | Wire `fss-codec-h265` `Decoder::new_main10` through ingest/daemon (with PQ/HLG vs BT.709 provenance), derive `fss capabilities --json` mechanically from clean witnesses, and resolve `franken_imports.json` (`frankensqlite`) status honestly. |
| `RC-99` / `RC-T92` | P0 · L | `GOAL-008/012/017/019`, `GATE-115/120` | Cross-Plane Composition (`NO_BEAD`, Phase 5 Pass 2) | Implement unified Sheaf $H^1$ cross-surface overlap checker (`sheaf_audit` across covers $U_1..U_6$) and A1–A10 timescale-separation interference harness proving zero cross-controller interference under simultaneous multi-fault stress. |
| `RC-100` / `RC-T93` | P1 · L | `GOAL-004/011`, `SLO-QUERY-001`, `NS-1/7` | Query / Graph Performance (`NO_BEAD`, Ambition Round 5 · `A7`) | Implement pure-Rust Leapfrog Triejoin (AGM worst-case optimal joins) + Roaring Bitmap masks for multi-camera spatio-temporal & evidence-graph queries with `GraphAlgorithmWitness` and brute-force oracle parity. |
| `RC-101` / `RC-T94` | P0 · L | `GOAL-020`, `NS-10/15`, `FSS-217`, `GATE-115` | Active Perception / VOI (`NO_BEAD`, Ambition Round 5 · `A8`) | Implement monotone submodular VOI probe selection over partition matroids + Lagrangian primal-dual shadow pricing with `(1 - e^{-c})/c` approximation & duality-gap certificates. |
| `RC-102` / `RC-T95` | P0 · L | `GOAL-007/021`, `NS-1/10/15`, `FSS-246..250`, `GATE-115` | Robustness / Causal Explain (`NO_BEAD`, Ambition Round 5 · `A9`) | Implement Wasserstein-$W_1$ DRO + CVaR tail-risk guards on `WorldEnvelope` robust classification + Pearl do-calculus SCM counterfactual engine & E-value sensitivity bounds for `explain --what-if`. |
| `RC-103` / `RC-T96` | P1 · L | `GOAL-003/009/010`, `SLO-LIVE-001`, `SLO-COST-001`, `NS-6` | Zero-Copy Pipeline / Storage (`NO_BEAD`, Ambition Round 5 · `A10`) | Implement zero-`unsafe` slab arena + `CachePadded` SPSC `Arc<MaskedFrameView>` ring (mask-before-publish, 0 hot-path allocs) + §1.4 LRC local parity tier over `fss-object` GF(256) RaptorQ. |

---

## December 17 · Would finishing the queue deliver the product?

**No. Keep the reference designation.** The strongest demonstrated user journey is a repeatable, local recording review. A second operator still cannot reliably take the suggested next step, determine the remaining session allowance, or prepare every action in the vision. Field accuracy, durable recovery of a commissioned installation and complete native release evidence remain open. The earlier goal grades below stand. A passing reference test alone changes none of them.

### What the queue would buy

At the start of this pass, 1,443 items were closed, 632 open, 15 in progress and eight explicitly blocked. Exclude one tombstone. Of 655 unfinished items, the graph marked 219 actionable. Three closed records still have unfinished blocking predecessors, including WP-050 with FSS-049 active. Treat their results as scoped historical evidence until reconciled. Only five of the 48 sibling import records have production admission. Six have adapters, 28 are censused and nine are planned. This is an inventory, with no inference of runtime use.

Read the following table with the [goal grades and priorities](#goal-by-goal-decision) and [scenario grades](#make-the-handoff-fail-in-a-way-a-second-operator-can-detect). The baseline includes RC-79–83 and excludes RC-84–88. **Yes** means the existing acceptance criteria could settle the scoped question if executed successfully. **Conditional** needs observations such as independent labels, metering or a controlled host. **Partial** leaves an integration or measurement condition open even after nominal closure. Each row has some coverage. The links identify a concrete implementation boundary and a nearby test, including tests that only exercise components. They do not certify execution on this tree. Proof numbers include proposed work. Metric names abbreviate active SLO IDs by dropping the prefix and default -001 suffix. All 28 are targets.

| Promise | Earlier queue | Inspect | RC proofs | SLO | Observation required before credit |
|---|---|---|---|---|---|
| GOAL-001 | partial | [source](../crates/fss-daemon/src/manifest.rs) · [test](../crates/fss-cli/tests/capture_rtsp_reconnect_cli.rs) | T63/68/69 | INGEST, CONTINUITY | Receiver and manifest support diverge. Reconnect one commissioned tuple after revocation and reject a silent fallback. |
| GOAL-002 | yes | [source](../crates/fss-reference/src/clock_sync.rs) · [test](../crates/fss-cli/tests/clock_drift_cli.rs) | T44/47/57/66/68 | INGEST, CONTINUITY | Bind packet, source, clock and gap roots. After restart swap an equal payload from a different stream. |
| GOAL-003 | partial | [source](../crates/fss-daemon/src/supervisor_tick.rs) · [test](../crates/fss-cli/tests/site_cli_contract.rs) | T58/70/75 | LIVE, DETECT | A live counter ends before display. Compare one optical frame with presentation under load and retain dropped frames. |
| GOAL-004 | yes | [source](../crates/fss-reference/src/calibration.rs) · [test](../crates/fss-cli/tests/site_calibration_cli_contract.rs) | T49 | CAL | Reserve unseen landmarks and a later pose before fitting. Withhold a shared calibration to test abstention. |
| GOAL-005 | conditional | [source](../crates/fss-reference/src/evaluation.rs) · [test](../crates/fss-cli/tests/evaluation_cli.rs) | T14/43/74/75 | QUALITY, RECALL, FALSE-ALERT, DETECT | Recompute fixed-threshold episode performance on disjoint owner sites. Clip time and synthetic labels cannot support this claim. |
| GOAL-006 | partial | [source](../crates/fss-reference/src/agent_orient/coverage.rs) · [test](../crates/fss-cli/tests/coverage_geometry_gap_cli_contract.rs) | T57/65/67/78 | CONTINUITY, AGENT-COMPRESSION | Keep the freeze visible at reconnect and on an unchanged ledger. Follow must either show the gap or name an executable recovery. |
| GOAL-007 | partial | [source](../crates/fss-cli/src/bin/fss-event/watch.rs) · [test](../crates/fss-cli/tests/agent_effect_cli_contract.rs) | T47/48/65/71/79 | ALERT | Use one exact revision in the explanation and recipient projection. Withhold a causal witness and recompute the conclusion. |
| GOAL-008 | partial | [source](../crates/fss-daemon/src/standing_alerts.rs) · [test](../crates/fss-cli/tests/commissioning_alert_contract.rs) | T48/62/66/71/76/80 | RECOVERY, AGENT-OBLIGATION | Cut after receiver acceptance and restore on a different host. Count actual attempts, obligations and compensation failures. |
| GOAL-009 | partial | [source](../crates/fss-daemon/src/perception/privacy.rs) · [test](../crates/fss-cli/tests/privacy_mask_cli_contract.rs) | T59/62/66/79/81 | DELETE | Trace a private marker through rendering, transfer and deletion. Hold one derivative and require an explicit blocker. |
| GOAL-010 | conditional | [source](../crates/fss-daemon/src/observer_supervisor.rs) · [test](../crates/fss-cli/tests/archive_work_process.rs) | T50/51/70 | COST-001, COST-002 | Account for idle, retries, rejected work and measured energy under a dated price sheet. Require independent counters. |
| GOAL-011 | partial | [source](../crates/fss-cli/src/compact_envelope.rs) · [test](../crates/fss-cli/tests/follow_cli_contract.rs) | T52/72/73/77/78 | AGENT, AGENT-ORIENT, AGENT-FOLLOW | An emitted handle is useful only if a cold client can read it. Exercise the priced follow from the exact emitted anchor. |
| GOAL-012 | partial | [source](../crates/fss-reference/src/one_version_replay.rs) · [test](../crates/fss-reference/tests/fss_199_one_version_replay_contract.rs) | T41/48/72 | RECOVERY | Change one proof from the neighboring run. Independently recover the exact decision fingerprint or identify the first mismatch. |
| GOAL-013 | yes | [source](../crates/fss-cli/src/status_cmd.rs) · [test](../crates/fss-cli/tests/status_real_root.rs) | T44/45/53/54/55/56 | RELEASE | Compare installed help, capabilities, selected assertions and deployed revision. A stale badge or guessed command fails. |
| GOAL-014 | yes | [source](../crates/fss-daemon/src/supervisor_tick.rs) · [test](../crates/fss-cli/tests/capture_rtsp_interruption_cli.rs) | T50/57/70/76 | QUIESCENCE, CONTINUITY | Freeze capture during queue saturation. Preserve bounded shutdown, explicit loss, and critical review work. |
| GOAL-015 | conditional | [source](../crates/fss-reference/src/deployment_session/feedback.rs) · [test](../crates/fss-cli/tests/search_and_memory_tests.rs) | T60 | AGENT-ACCRETION | Replay immutable feedback after a contrary label. Only a preregistered later cohort may justify proposed changes. |
| GOAL-016 | yes | [source](../crates/fss-daemon/src/manifest.rs) · [test](../crates/fss-cli/tests/onvif_native_capture_cli.rs) | T44/45/53/63/68/69/72 | MODEL | Install an older reader alongside a new adapter. Verify stable identity, refused unsupported modes and default isolation. |
| GOAL-017 | conditional | [source](../scripts/qualify.sh) · [test](../tests/test_rel_inv_006_partial_matrix.py) | T46/51/53/64 | RELEASE | Drop one native asset and one prerequisite separately. Any visible release root fails. Require controlled host receipts. |
| GOAL-018 | conditional | [source](../crates/fss-reference/src/evaluation.rs) · [test](../crates/fss-cli/tests/retained_package_evaluation_cli.rs) | T14/43/56/60/70/74/75 | QUALITY, RECALL, DETECT | Seal labels, exclusions and costs before comparing runs. Record variation by site and retain every unsupported stratum. |
| GOAL-019 | partial | [source](../crates/fss-reference/src/agent_orient/frontier.rs) · [test](../crates/fss-cli/tests/query_surface_contract.rs) | T55/65/78 | QUERY, AGENT-COMPRESSION | Run the proposed next operation with exactly the advertised view and rights. Require the same semantics through CLI and MCP. |
| GOAL-020 | partial | [source](../crates/fss-reference/src/agent_orient/capsule.rs) · [test](../crates/fss-cli/tests/agent_rehearsal_contract.rs) | T51/52/61/70/77 | AGENT-DECISION, AGENT, AGENT-ORIENT | Charge both historical and current reconstruction. Compare paired tasks at equal error, authority and intervention limits. |
| GOAL-021 | partial | [source](../crates/fss-reference/src/world_envelope_builder.rs) · [test](../crates/fss-reference/tests/fss_243_world_envelope_builder_contract.rs) | T61/67/79/80 | AGENT-ROBUSTNESS | Carry an unlikely high-loss world from compression into an actual prepared choice. Invalidate one assumption before approval. |
| GOAL-022 | partial | [source](../crates/fss-reference/src/deployment_session.rs) · [test](../crates/fss-cli/tests/session_cli_contract.rs) | T41/48/65/66/77 | AGENT-HANDOFF, AGENT-RESUME | Reconstruct after host loss with only retained roots. Require truthful remaining budget and no duplicated authority or effect. |
| GOAL-023 | partial | [source](../crates/fss-reference/src/deployment_session/investigation.rs) · [test](../crates/fss-cli/tests/mcp_14_ops_adversarial_e2e.rs) | T41/48/65/77 | AGENT-OBLIGATION | Race two agents for the last allowance. Retain dissent, one accountable owner and no silent double spend. |
| GOAL-024 | partial | [source](../crates/fss-reference/src/agent_follow.rs) · [test](../crates/fss-cli/tests/follow_subscription_cli_contract.rs) | T52/55/67/73/78 | AGENT-COMPRESSION, AGENT-FOLLOW | Resubscribe with a pending receipt after a permission change. Prove no stale hidden result or swallowed transition. |
| GOAL-025 | conditional | [source](../crates/fss-search/src/memory_curation.rs) · [test](../crates/fss-cli/tests/search_and_memory_tests.rs) | T60 | AGENT-ACCRETION | Withdraw a harmful procedure, replay the prior episode unchanged and keep negative evidence in the next comparison. |
| NS-1 | conditional | [source](../crates/fss-daemon/src/supervisor_notifications.rs) · [test](../crates/fss-cli/tests/corroborate_stream_cli.rs) | T43/61/67/76 | RECALL | Separate two views of one domain from independent sensors and preserve calibrated abstention. |
| NS-2 | conditional | [source](../crates/fss-reference/src/evaluation.rs) · [test](../crates/fss-cli/tests/evaluation_cli.rs) | T43/74/75 | FALSE-ALERT | Test a routine resident trip next to unrelated motion. Deduplicate interruptions without stable personal identity. |
| NS-3 | partial | [source](../crates/fss-reference/src/agent_orient/liveness.rs) · [test](../crates/fss-cli/tests/coverage_timeline_cli.rs) | T57/65/78 | CONTINUITY | Keep stale pixels despite advancing packets visible in the offered heartbeat and follow response. |
| NS-4 | yes | [source](../crates/fss-daemon/src/manifest.rs) · [test](../crates/fss-cli/tests/capture_rtsp_reconnect_cli.rs) | T63/68/69 | INGEST | Change the admitted device mode under a valid old recording. Require a new generation and no renewed right. |
| NS-5 | conditional | [source](../crates/fss-reference/src/ns_5_manual_drone_calibration.rs) · [test](../crates/fss-cli/tests/ns_5_manual_drone_calibration_cli_e2e_contract.rs) | T49/63 | CAL | Test an independent manually captured pose and occlusion with bounded residuals. Never automate a flight. |
| NS-6 | yes | [source](../crates/fss-reference/src/deployment_backup.rs) · [test](../crates/fss-cli/tests/archive_restore_matrix_cli.rs) | T62/66 | ARCHIVE, RECOVERY | Interrupt archive and destroy only the synthetic source copy. Differentiate staging from a verified cold restore. |
| NS-7 | partial | [source](../crates/fss-cli/src/effect_cmd.rs) · [test](../crates/fss-cli/tests/export_package_cli.rs) | T54/71/79/80 | AGENT-OBLIGATION | Prepare evidence export or a permitted pose change from an actual investigation. Swapping the intent cannot carry approval. |
| NS-8 | partial | [source](../crates/fss-reference/src/deletion/plan.rs) · [test](../crates/fss-cli/tests/deletion_scope_cli_contract.rs) | T59/62/66/81 | DELETE | Prepare an authorized event closure. A protected copy must prevent the final deletion claim after restart. |
| NS-9 | partial | [source](../crates/fss-reference/src/agent_orient/capsule.rs) · [test](../crates/fss-cli/tests/session_cli_contract.rs) | T52/65/67/78 | AGENT-ORIENT | Use a cold reader and its offered next view. Remove prior chat and one grant and require an explicit reason to stop. |
| NS-10 | partial | [source](../crates/fss-reference/src/world_frontier_generator.rs) · [test](../crates/fss-cli/tests/investigate_cli_contract.rs) | T61/67/77 | AGENT-DECISION | Compare a finite ambiguity oracle with the affordable frontier after prior expenditures. Reprice one probe. |
| NS-11 | partial | [source](../crates/fss-reference/src/deployment_session.rs) · [test](../crates/fss-cli/tests/session_cli_contract.rs) | T41/48/65/77 | AGENT-HANDOFF | Revoke a grant between handoff and resume. Expire stale advice while preserving unresolved debt and charges. |
| NS-12 | partial | [source](../crates/fss-reference/src/deployment_session/investigation.rs) · [test](../crates/fss-cli/tests/mcp_14_ops_adversarial_e2e.rs) | T41/48/77 | AGENT-OBLIGATION | Race two claims in independent sessions. Require a single fenced action, visible disagreement and explicit denial. |
| NS-13 | conditional | [source](../crates/fss-search/src/memory_guard.rs) · [test](../crates/fss-cli/tests/search_and_memory_tests.rs) | T60 | AGENT-ACCRETION | Pair an earlier false alarm with a true positive. Test a later held-out failure and reject silent policy activation. |
| NS-14 | partial | [source](../crates/fss-reference/src/deployment_backup.rs) · [test](../crates/fss-cli/tests/deployment_backup_cli.rs) | T41/48/62/65/66/77 | AGENT-RESUME | Recover a lost alert acknowledgement and staged archive together. Retain the remaining allowance after a second handoff. |
| NS-15 | partial | [source](../crates/fss-reference/src/agent_orient/frontier.rs) · [test](../crates/fss-cli/tests/investigate_cli_contract.rs) | T61/67/70/77 | AGENT-DECISION | Change the cost and rights of the cheapest discriminating observation. The chosen legal action or stop must change when required. |

### Where a second operator gets stuck

The cached installation exercised all 14 registered operations on isolated data. Six returned OK and doctor returned partial. Seven refusals cover follow and deliberately missing case, plan, event or feedback state. Refusing an invalid commit, wait or cancellation proves no positive effect. A local schema alias map was still needed. The package has no verified source binding.

| Owner and size | Observable failure or missing route | Contract and independent stop test |
|---|---|---|
| RC-84 / T77 · P0 L | With an 800-token opening, resume reported 1,518 consumed, 800 requested and zero remaining. The next 757-token orientation succeeded. The same reconstruction appeared at larger grants. The CLI adds basis and result costs, while reference orientation is read-only. | Separate per-view admission, cumulative spend, reserved authority and reconstruction cost. Reconcile handoff against an independent journal at each interruption. A zero in one field cannot establish overspend or authorize a retry. |
| RC-85 / T78 · P0 M | Brief offered AOP-004 with Pulse and no precondition. On the same site with standing history absent, default and explicit Pulse immediately refused with ERR-AGENT-CONTEXT-INCOMPLETE-001. Explicit Brief succeeded. With a verified empty test journal all three succeeded. All six CLI/MCP pairs agreed. | The frontier must price a feasible view or return a typed block with an actionable alternative. Keep missing, empty, corrupt and withheld distinct. Replay literally with no inferred flags. Never create empty history as recovery. |
| RC-86 / T79 · P1 L | Export exists below the agent interface. The cached CLI rejected export with exit 2 and MCP rejected it with -32602. | Prepare the exact authorized export through AOP-007 and bind AOP-008 to that revision, recipient and privacy projection. Revoke before commit. An independent recipient must see no bytes on denial. |
| RC-87 / T80 · P2 XL | PTZ has wire and lease machinery. Both agent parsers refused the intent. | Keep physical control disabled. Prove refusal on unsupported tuples and exercise a sealed simulator with an expiring lease, changing pose, uncertain acknowledgement and independently reconciled restoration. Real admission is separate. |
| RC-88 / T81 · P1 XL | A standalone deletion walk exists. Both parsers refused delete as an agent plan. | Prepare a witnessed closure over disposable synthetic objects only. Add a hold after preparation, restart at each boundary and independently inventory copies before any completion claim. |

The installed MCP catalog lists alert, close, mission-bind, mission-assess and camera-supervision as plan intents. See [CLI parsing](../crates/fss-cli/src/effect_cmd.rs), [MCP control](../crates/fss-cli/src/bin/fss_mcp/control.rs) and [reference preparation](../crates/fss-reference/src/deployment_session/plan.rs). The current surface may omit unqualified effects. These are future integration obligations under NS-7/8. Extending a parser alone would be unsafe. Preserve the existing operation IDs and separate prepare and commit capabilities. Never infer authority from a recommendation.

### How much time does a read take here?

One excluded warm-up followed by 30 fresh processes per case on the same synthetic site gave median and nearest-rank p95 wall milliseconds of 97.85 and 137.41 for query, 141.16 and 232.85 for Pulse, and 142.25 and 240.82 for Brief. The three series had stable fingerprints within each case. Startup, serialization and host contention are included. The query series cannot score a warm service target. Compare identical roots in cold and warm runs, separately time dispatch, storage, reconstruction, validation and transport, record failures and peak memory, and require a controlled release build before tuning. Retain raw samples and uncertainty by site.

### A second operator must be able to act on the answer

Replay the following journey from an archived installation without chat, source lookup, inherited credentials or an implicit principal. Keep a separate ledger of what the operator actually reads.

1. T72 and T73 open the negotiated profile offline. T76 supplies a queued incident with a lost acknowledgement. T65 varies standing history while the core ledger stays fixed. Distinguish absent, verified empty, pending, torn, rotated, withheld and restored. The expected answer depends on the independent receiver record. A quiet ledger proves no absence.
2. T78 records every literal offer, cost, precondition and invalidator. T52 executes it from the advertised anchor. Compare full and compact, CLI and MCP, plus a different reader after revocation. With a fixed basis the proposed action must be usable. With changed evidence require the specific invalidator and a priced safe continuation or a terminal reason. A successful substitute selected by the test author fails this check.
3. T77 measures preparation, old and new view reconstruction, output, refusal, retry and hydration separately. In the paired experiment the follow offer named zero tokens and 250 bytes. A successful empty-history Pulse reported 584 tokens against 300 requested and a 10,383-byte wire reply. [Follow rendering](../crates/fss-cli/src/follow_cmd.rs) adds both views. [Frontier construction](../crates/fss-reference/src/agent_orient/frontier.rs) quotes the deployment read. Those scopes differ. Preserve both and disclose a bound for the entire next decision. Never equate wire size with storage reads.
4. T61 reprices the cheapest observation after settlement and a second handoff. Compare affordable, permission-filtered outcomes with the full protected world set. Count failed reads, repairs, repeated context, operator interruptions and unresolved obligations. A cheaper answer that loses a critical world fails. T41 tries to splice another successful run into the evidence consumed by T64.

A one-token request refused in all three sampled views. Pulse at its 120-token target refused and its 300-token maximum succeeded on the sampled site. Brief and Epistemic Map succeeded at target and maximum. All three rejected maximum plus one. Keep the 120-token test distinct from the maximal view, and distinguish a legitimate deadline before observation from a verified quiet interval.

### One incident, three different authorities

Begin NS-7 at the overnight delta. Inspect a benign classification, hydrate its evidence, compare a similar previous false alarm, then prepare the requested action. Compare decisions with one historic label withdrawn. Remain read-only after preparation. For NS-8 the operator requests closure. A typed plan on the shared agent surface is a proposed integration choice. The scenario requires an operator route and verifiable deletion even if ordinary agents remain denied.

Freeze one evidence revision and use the following authority matrix. At the [capability boundary](../registries/CAPABILITIES.md) test absent planner rights, prepare alone, orchestration commit alone, and both orchestration and exact domain rights. Recheck generations at every consequential cut. Include an unchanged alert as the compatibility control. Substituting any other tagged intent must invalidate its approval even with the same actor, target and idempotency key. Unknown versions must remain readable as unsupported, with no dispatch.

| Domain | Additional bound facts | Independent verifier | Worst permitted outcome when uncertain |
|---|---|---|---|
| [Export](../crates/fss-reference/src/export_package.rs) | Recipient, purpose, redaction, exact included and omitted ranges, expiry, publication root | Offline recipient opens sealed permitted bytes and searches for a withheld marker in metadata as well as payload | Hide incomplete roots, reconcile ambiguous publication and never resend blindly |
| [PTZ](../crates/fss-reference/src/onvif/ptz_lease.rs) | Exact tuple, lease epoch, pose bounds, protected zones, calibration generation, stop and return rights | Sealed pose trace independent of producer receipts | Impair coverage immediately, keep a restoration obligation and require current authority for any compensating move |
| [Deletion](../crates/fss-reference/src/deletion/walk.rs) | Scope, closure frontier, shared references, holds, policy, offline replicas and expiry | Compare a synthetic pre-inventory and independent rescan including graph edges, model caches, reports and memories | Report the exact permissible blocker, leave inaccessible copies unresolved and withhold the completion claim |

Run two crossed histories. Stage an authorized redacted export, prepare deletion, then make a new copy visible or impose a hold. Invalidate the old closure. Reverse publication order and prove the export cannot resurrect a revoked object. In a separate simulator run, change pose after an absence witness has been read. Invalidate that witness, any prepared action relying on it and stale compact guidance. Preserve the prior historical evidence. A successful transport reply settles neither incident. Keep irreversible operations confined to disposable fixtures and device authority at zero.

### How to catch a convincing but wrong replay

Use small exact examples as independent controls before scaling the workload. The local specification exercise in `oracle.py` enumerates the following cases. Its results describe the controls themselves. They provide no product, device or field credit.

* **Conservation.** For each priced dimension and grant epoch, available equals admitted grant plus authorized additions less distinct settled debits and live reservations. A settlement replaces its reservation once. Keep signed differences during verification. Repeated requests under one identity must reproduce the original disposition or a typed conflict. For two distinct one-unit consumers and a shared unit, the two check-before-settle orders have six interleavings. A deliberately stale check overspent in four. Revalidation at indivisible settlement rejected the second spend in all six. Preserve request, cancellation, recovery and handoff order. Reject any history with no legal order respecting real-time precedence.
* **Authority.** Cross four prepared tags with four submitted tags. All twelve off-diagonal combinations fail, and the four matching combinations still require every other grant. For each of revocation, new descendant and pose change, enumerate the three positions relative to prepare and commit. The three intervening changes invalidate a stale preview. A change before preparation needs a fresh evaluation. A later one cannot rewrite the prior result and may create an obligation.
* **Measurement.** Count integer ticks by property in the small control. For one 1,000-tick interval, an identical duplicate, a half overlap, a second property and a 300-tick blind gap, the results are 1,000, 1,000, 1,500, 2,000 and 700. Compare with a per-property sorted endpoint sweep in O(n log n) time and O(n) space. Keep independent onset intervals. For detection [d0,d1] and onset [a0,a1] the latency interval is [d0−a1,d1−a0]. Keep negative values, ambiguous ordering and censoring. If clock errors share a source, retain the joint constraint.
* **Bounded search.** For chains of lengths m and n enumerate the binomial number of merges on the tiny corpus. Preserve all conflicts on allowance, rights, evidence, lease, visibility and obligations. Collapse two orders on larger runs only with a commutation witness over state and output. Record retained and skipped schedules, first divergent transition, seed, CPU, memory, bytes, time and operator cost. Exhaustion is unresolved. Compare every optimization with the small full enumeration and fail a control with the fence deliberately removed.

### Scope of the release decision

The proof graph serves a scoped rehearsal. Freeze its claim set before running. List each support tuple, gate, operation, view and SLO by registry identity. Resolve repeated plan labels with the [stable ID map](../architecture/stable_id_resolution.json). The second GOAL-019 and GOAL-020 are 024 and 025. The second NS-9 and NS-10 are 14 and 15. Missing proof leaves that claim unresolved. A successful rehearsal grants no release authority.

| Independent boundary | Evidence still needed | Failure that should change the answer |
|---|---|---|
| [Twin](../BLENDER_TWIN_INTEGRATION_PLAN.md) and graph | T49 tests unseen geometry against independent physical landmarks. T67 checks protection through the deployed projection and verifies graph witnesses on the same root. | Change a lens or pose, mirror one coordinate, swap two anonymous tracks or remove the decisive edge. A forecast must never supply its own observation. |
| [Observer](STREAMING_SEMANTIC_OBSERVER_PLAN.md) | SSO-12–20 remain open from deletion through spatial projection, standing watches, verification, investigation, retrospective scans, evaluation, recurrent state and integrated proof. | Revoke one source and rotate a generation. T59 must expose every copy or blocker and T65 must preserve unresolved work. Keep live provider proof conditional on separate authority. |
| [Footage deployment](VITTLES_FOOTAGE_PLANE_PLAN.md) | VIT-013 starts measured standards capture. VIT-005/006/008/009/015/016/020/021/023/024/025 and 014 retain their own support limits. D5, D6 and D7 remain open decisions. | A changed tuple or expired grant stops that path in T63. Refuse unsupported retention, remote access and unattended recording. A local clip cannot settle a named installation. |
| Field quality | T43 qualifies the negative controls. T14 consumes them before any field claim. T64 requires both for the applicable decision. | Remove consent, a held-out property or its clock witness. Keep the diagnostic score and withhold the affected field claim. |
| Native publication | T41 rejects valid proof from a different run. T64 consumes its result and checks each required DSR input and target separately. | Remove one host asset or substitute a genuine receipt from a neighboring revision. No release root may become visible. |

At intake T64 had no blocking path to the open goal, gate, SSO or VIT families or the 42 open numbered FSS feature issues. Its own description explicitly needs T41. Make that particular dependency executable. Keep optional devices and owner authorizations as conditional evidence. The three pre-existing closed items with open prerequisites are fss-9vl46, fss-aosu-entitlement-4lrhw and fss-x4a.11.10. Their owners should reconcile the exact accepted scopes before any downstream credit.

### Work order and proof consumers

Start RC-83 for critical incident visibility and RC-85 for usable recovery. RC-79 can proceed independently on the offline reader. RC-84 must settle the unit of accounting before choosing a cheaper probe. In parallel, RC-81/82 define what to measure before a field trial. Then test authorized disclosure and the operator deletion route on isolated data. Defer any physical control.

| Start with | Independent proof | Who consumes the result | Failure to retain |
|---|---|---|---|
| RC-79, RC-80 | T72 then T73 | T52 | A client needs a guessed schema alias or a silently changed view |
| RC-81, RC-82 | T74 and T75 | T43 then field-specific T14 | Duplicate exposure or unwitnessed onset changes a field verdict |
| RC-83 | T76 | T48 | A distinct critical interruption has no disposition |
| RC-84 | T77 | T61 | The same unit can be spent twice or repairs disappear from cost |
| RC-85 | T78 | T52 | The advertised next operation cannot run at the advertised basis |
| RC-86, RC-87, RC-88 | T79, T80 and T81 | T41 | Approval crosses intent, recipient, generation or stale closure |

T64 consumes the scoped results, including T41. Proof edges represent a requirement for accepting the result. Negative fixtures and independent implementation work can start sooner. Keep device authorization, field admission and controlled native publication separate. DOC-021 was the largest listed upstream blocker at intake with 117 downstream issues. The tracker forecast extrapolates activity across unrelated work and cannot estimate an owner's installation date.

### Reproduce and interpret this review

The local evidence directory is `qualification-artifacts/reality-check-2026-12-17-phases/`. Verify its SHA256SUMS first. From the repository root, run `python3 -B "$bundle/check.py"` on a private copy of the bundle to recalculate the table, ensuring that `assessment.json` still matches. Run `python3 -B "$bundle/oracle.py"` and compare the result with `oracle.json`. The four diagnostic drivers are `mission.py`, `budget.py`, `follow.py` and `intents.py`. Each takes the absolute directory of an installed test package as its only argument. Use an isolated disposable directory, fixture-only principals and the recorded binary hashes. Compare decision identities and dispositions separately from timings. The prior recording and qualification evidence is in the independent-reader bundle described below.

The source inventory matched 46 distinct dispatch names to handler modules and cached help. No direct todo or unimplemented macro was found in those entry functions or the linked source and test files. The inventory cannot establish the behavior of every subcommand. Of the 40 questions above, seven have sufficient criteria for the scoped question, ten need independent observations and 23 leave an integration or measurement condition. These are review judgments about the earlier queue. Preserve the older dated snapshots below as history.

For a controlled run, freeze expected case identities, build, grant, redaction, clock and input roots before starting. Start with an empty cache, repeat warm, then relocate without the source checkout. Test one grant less than required, the exact limit and one above it. With the last affordable view reserved, interrupt delivery of a distinct urgent event, revoke the actor and hand off. Require explicit unresolved work even if the next view refuses. Recompute the score from sealed inputs on a second host. Reject any missing row, unpriced repair, leaked private marker, stale identity or repeated effect. Never report a threshold win across an unresolved interval.

## December 17 follow-up · Can a second operator verify what happened?

**Keep the reference designation.** An operator can reproduce a recorded event, approve it once, query it and explain it. An independent client still needs local knowledge to read the replies. An owner cannot yet infer the nuisance rate or response time at a property from this demonstration. A distinct incident can encounter a full alert budget before any delivery record exists. A successful backup of the reference recording leaves recovery of the commissioned site unproven.

Start by making the existing successful run independently readable and making every decision to withhold an alert accountable. Keep the ongoing standing-history and native-restore work. Before collecting expensive field data, fix the unit of exposure and specify exactly when each episode becomes detectable. None of these steps authorizes a device, a delivery, a policy change or a release.

### What changed since the takeover review

The [goal table](#goal-by-goal-decision) still has **17 partial, six unproven and two blocked** outcomes. The two blockers are field accuracy and local release qualification. The [15 scenarios](#make-the-handoff-fail-in-a-way-a-second-operator-can-detect) include nine partial and six unproven outcomes. The following observations supersede earlier results only on the sampled builds and paths.

| Question | Observation | Limit |
|---|---|---|
| Can a user finish a bounded task? | Importing the public after-hours clip twice yielded the expected identity. Preview, approval and retry each decoded 64 frames and found three proposals. New publications were 0, 1 and 0. Retry reported one existing publication. Query and forensic explain returned the expected event. | A motion proposal carries no independent count of people or threat label. Backup planning selected `reference-core-local-v1` here. It refused the newly commissioned root with `ERR-BACKUP-IO-001`. RC-73/T66 still own actual restoration. |
| Can an agent resume safely? | Quickstart left streaming, decode, retention, observation and verification unknown. Missing standing history now produces a reconciliation warning. Empty and damaged histories behave differently. On the fresh root, Pulse, Brief and Epistemic Map hydrated byte for byte. One byte short on Pulse refused with exit 5. | After a synthetic disconnect the same cached client refused Pulse at default, 120 and 300 tokens. Brief and Epistemic Map still worked. This stopped the rehearsal before the alert. Keep the required Pulse assertion in T22 and preserve T65 for concurrent send, revocation, restore and handoff. |
| Is this installable and qualified for another owner? | The cached multicall package passed the installed help check across 46 names. The policy checks resolved 3,597 references in 213 schemas, found 74 implemented and 159 declaration-only constitution entries and reported 28 target SLOs, one tombstone and zero achieved. | Both policy and Rust lanes stopped at the manifest audit. Three digest mismatches and five unlisted scripts preceded this review. There is no clean source binding or verified complete native release matrix here. The cache cannot establish which sources were shipped. |

### Five decisions that could still be wrong after the previous queue closes

Each row names the owner, the specific observation that could falsify the current interpretation and a separate acceptance test. All five affect P0 claims. M crosses a bounded interface and L spans components. T numbers are independent proof tasks in the existing bridge epic.

| Decision and size | Evidence and existing boundary | Required outcome |
|---|---|---|
| RC-79 / T72 · M · GOAL-012/013/016 | An offline reader keyed by declared schema IDs fails on `sensor_capsule.v1.json#/$defs/digest`. The response ID uses the .invalid host and the sensor ID uses .dev. The adjacent-file resolver in `scripts/schema_validate.py` succeeds. | Package a digest-bound offline resource map. A cold reader must resolve the same documents and fragments without source-tree layout, guessed host substitutions or a network. |
| RC-80 / T73 · M · GOAL-011/019/024 | With temporary local aliases, 15 full replies validated, including one partial doctor result. Three CLI views matched their full MCP counterparts. The same envelope ID on compact Pulse, Brief and Epistemic Map lacks 31, 24 and 24 of 40 required fields. `crates/fss-cli/src/compact_envelope.rs` adds an unregistered `wireProfile`. T52 proves hydration, which a strict client may never reach. | Register the projection and its negotiation separately from full validation. Preserve a single semantic envelope, exact hydration, errors, older readers and safe refusal. Never loosen the closed full schema to admit the projection. |
| RC-81 / T74 · L · GOAL-005/018 | One true and one false match in 1,000 observed ns exceeded a synthetic budget of one false per 1,500 ns. A second clip ID with identical declared source, property and session doubled the denominator to 2,000 ns and passed. This agrees with [the clip definition](EVENT_EVALUATION_CLI.md). T43 still needs an independently witnessed property denominator. | Keep v1 reproducible. Count eligible physical time once per property and false alert episodes once per declared incident. Prove overlap, missing coverage, unrelated properties and conflicting duplicates separately. |
| RC-82 / T75 · L · GOAL-003/005 | Truth starts at 100 ns and a match at 650 yields 550 ns with and without a gap covering 100 through 599. `crates/fss-reference/src/evaluation.rs` subtracts truth start. An all-gap control reports no observed time. Plan §§24.1 and 24.6 require a separate detectability witness. | A witnessed onset at 600 would yield 50 ns. The gap alone supplies no such witness. Preserve censored misses, early detections, clock uncertainty and separate candidate, dispatch, receipt and acknowledgement times. |
| RC-83 / T76 · L · GOAL-006/008/014/022 | Plan §18.3 protects distinct high-severity events. `standing_alerts.rs::check_admission` tests cooldown by rule, zones and kind and rate by rule. Its arguments omit severity. The daemon caller in `supervisor_notifications.rs` can return before evaluation and discards the returned decisions. T65 primarily reads existing history. | Account for decisions before enqueue. Distinguish retry, new critical event, refusal and lost acknowledgement. Preserve a bounded, visible review obligation under pressure without bypassing authority or automatically resending. This is a source-level risk. No missed live alert was observed. |

### Where the independent reader diverges

Restrict the static check to the 160 schemas with absolute root IDs. Resolve cross-document references against the active base and strip fragments only for resource lookup. Of 511 occurrences, 42 in 18 documents name eight addresses missing from the declared-ID catalog. A packaged retrieval URI can legitimately differ from an ID. The missing evidence is the binding between those addresses and the installed bytes. Require a digest for each binding, deterministic resource and fragment resolution, bounded traversal of recursive references and rejection of ambiguous aliases. Test the remaining relative roots with an explicit retrieval base.

The repository checker `scripts/json_instance_validate.py` also accepted each full response and rejected each compact reply at missing `contractBasis`. The cached compact representations consumed 1,462, 2,363 and 2,358 bytes for Pulse, Brief and Epistemic Map respectively, excluding the terminal newline. They quoted 33,957, 46,559 and 46,694 bytes for the corresponding full responses. Count those reads, refusals, stale handles and retries when comparing decisions. Keep the existing 1,536-byte Pulse and 4,096-byte compact-open fixture limits. A wire byte limit and a view token budget constrain different things.

The post-disconnect error was `ERR-AGENT-CONTEXT-INCOMPLETE-001` at the first offline snapshot in `scripts/e2e/rc_standing.py`. Test the refusal and its priced recovery separately from the scenario that requires a successful read. A torn journal also produced distinct exits of 7 for status, 3 for agent doctor and 1 for each tested orientation. An invalid query target returned a syntax error and supplies no evidence about alert history.

### One incident, three independent answers

Seal two overlapping views of one property and one shared blind interval. Record a nuisance interruption, then a different urgent incident in the same zone during cooldown. Let an authorized local receiver accept a request and lose the acknowledgement. Revoke original-media access, shut down the first host and hand the recovered state to a restricted second reader. Keep the receiver transcript, physical schedule and label adjudication outside the producer. Use the following three comparisons on the identical incident subset.

1. **What could the owner have seen?** T74 and T75 feed T43. A second camera covering the same time cannot double exposure. A real additional property can. Missing visibility cannot count as either success or absence. Require a stated reason for each exclusion and a separate bound for each supported latency.
2. **What interrupted the owner?** T76 feeds T48. Check the pre-admission decisions against the event journal, then reconcile attempted deliveries against the external count. Replaying a revision cannot create a second send. A different critical event must survive as independently actionable work even if the only permitted outcome is a blocked escalation.
3. **What can the successor verify?** T72 feeds T73, then T52. Parse the reply with an independently installed reader, follow the priced handle under current rights, and recover the same gaps and unresolved work. Withdrawing the grant must invalidate access without erasing the obligation. A cache miss or an exhausted budget must leave a safe next action.

T64 already depends on T43 and T52 and reaches T48 through RC-71. Match exact roots or prove each intervening transition. Swap in a genuine receipt from a neighboring revision and require rejection. Keep the field cohort, controlled compatibility replay and platform matrix separately scoped. The controlled incident can disprove coherence without qualifying the population.

### What would change the field verdict

* **Exposure.** Freeze the coverage rule before opening the holdout. Map supported intervals to checked half-open ticks on a witnessed property clock. Group simultaneous endpoints and integrate the rule once per interval. Compare a sorted sweep against exhaustive tick enumeration on tiny schedules, including nested, touching and contradictory inputs. Charge sorting, predicate updates and witness size. Reject overflow. A union of camera uptime alone can hide a blind zone.
* **Rate.** For false episodes in `[f0,f1]`, eligible ticks in `[e0,e1]` and `D` ticks per day, a conservative enclosure is `[D·f0/e1, D·f1/e0]` when `e0 > 0`. A possible zero denominator cannot earn a pass. Compare exact ratios before rounding. Keep exposure uncertainty distinct from sampling uncertainty. Report all five §24.7 operating points with supported 95% intervals clustered by property and session, paired incumbent results, disputed-label sensitivity and unsupported strata. A zero observed miss count still needs a bound.
* **Delay.** With witnessed onset in `[a,b]` and detection in `[c,d]`, retain signed bounds `[c−b,d−a]`. Cancel only proven shared offsets. Enlarge the clock uncertainty and check that the guaranteed result cannot improve without new evidence. Count early, ambiguous, missed and right-censored episodes. A median over successful matches cannot stand in for deadline coverage.
* **Admission.** At each verified prefix account for every eligible revision by disposition or named coverage loss. Saturate all reserved capacity and interrupt the decision write. The last verified sequence must still bound reconciliation. Permute independent inputs while preserving the order of shared token consumption. An unresolved first attempt and a blocked second escalation must both survive restart.

### Scope and confidence

The starting tracker had 2,088 issues plus one tombstone. Of these, 1,435 were closed, 622 open, 23 in progress and eight explicitly blocked. Graph analysis found 222 actionable and 431 waiting. All 25 goals and 15 scenarios had references. Literal active references missed GOAL-016 and NS-14, both covered by the compatibility and takeover work below. Shorthand, retired IDs and mentions in prose are weak ownership signals. Neither 208 closures among 250 numbered tasks nor 14 among the last 50 measure operational readiness. The five gaps above concern specific observations missing from the acceptance tests.

The inventory indexed 763 Markdown files. The review traced contract and implementation paths and exercised the CLI and MCP. **1,008 Python tests passed** across two disjoint runs of 132 and 876 tests. The second run covered schema validation, proof receipts, semantic boundaries, seed requirements and release claims. The traceability check covered 533 identities without reporting a violation. Its families omit goals, scenarios and SLOs, so RC-63/T56 remains necessary.

The isolated cache reported 67 implemented entries, two partial, eight unimplemented and zero qualified. Neither offline build yielded a fresh package. The executable results apply only to the cached identities in `binaries.json`. On December 17 at 23:52 UTC the [homepage](https://franken-surveillance.com/) returned 200. Requests to `/capabilities.json`, `/incidents/after-hours/` and `/watch/night-digest/after-hours-watch.json` returned 404. This establishes only the behavior of those paths at that time. RC-61/T54 still needs a deployed revision and working links.

### Work that can start now

The five new pairs are children of `fss-rc-bridge-epic-tzu2o`. Run `br show` on the full ID by appending the suffix. Each implementation was ready at the final graph check. Each proof waits for its implementation. Keep the existing work claims on RC-72, RC-73 and RC-78.

| First useful change | Implementation | Independent check | Consumer |
|---|---|---|---|
| Preserve the second urgent event, including blocked escalation | .146 · RC-83 | .147 · T76 | T48 |
| Make a full response portable to a cold reader | .138 · RC-79 | .139 · T72 | T73 |
| Make a compact response independently readable | .140 · RC-80 | .141 · T73 | T52 |
| Freeze field exposure before collecting a holdout | .142 · RC-81 | .143 · T74 | T43 |
| Label detectability without peeking at detections | .144 · RC-82 | .145 · T75 | T43 |

Only four existing tasks received new notes or dependencies, T43, T48, T52 and T64. Other work progressed concurrently. The graph then had 1,443 closed, 632 open, 15 in progress, eight blocked and one tombstone. Of 655 nonterminal issues, 219 were actionable. The planner also flagged SSO-12 for transcript custody and deletion. Graph priority grants no device or account authority. `bv` skipped cycle analysis due to graph size. Both `br dep cycles --include-closed --blocking-only` and an independent topological sort found no cycles in 6,370 blocking edges. Parent links express containment and must stay out of the scheduling graph.

### Reproduce the follow-up

Use the [engineering handoff](SESSION_HANDOFF_2026-12-17_INDEPENDENT_READER.json) and the local bundle `qualification-artifacts/reality-check-2026-12-17-independent/`. Verify `SHA256SUMS` inside that directory. From the repository root, run the bundle's `closure.py` and then `audit.py`, `native_validate.py`, `measure.py`, `standing.py` and `exercise.py` with an absolute installed binary directory as the first argument to each binary probe. Append `quick film` for the last script. Use the separate sealed loopback procedure in the handoff for the disconnect. Compare outputs to the retained diagnostic records. The bundle excludes binaries, private media and credentials. It is local and ignored by Git.

The shared checkout started with 1,293 changed paths including 166 staged deletions. Local main and master were twelve commits behind the inspected remote tips. A later audit found a fourth digest mismatch in `crates/fss-reference/src/agent_orient/capsule.rs`, which changed during the review. The original three mismatches and five unlisted scripts remained. See `final-manifest.log` for each path. These working observations cannot certify either revision. Require a clean source, exact sibling closure and controlled native qualification before changing a public claim. The earlier reviews below preserve their original evidence boundaries.

## December 17 review · Can a second operator safely take over?

**Decision — keep the unqualified reference label.** Use the local tooling for bounded experiments. A clean checkout, a commissioned site and an observed incident still have different recovery paths. A person leaving the console needs a second reader to see every outstanding notification, recover the original evidence under current rights and know which action would duplicate a send. Start with standing alerts and native recovery.

**Source boundaries.** H is local main `87a7b66b8`. R is the inspected origin/main and origin/master `5381deb43`, twelve commits ahead. W is the shared working directory. At intake it changed 1,324 paths, including 166 staged deletions and 403 untracked files. It overlapped 38 of 68 incoming paths. C is the isolated cached CLI pair from December 15 with no proven source binding. Receipt details, replay conditions and invalidators are in the [engineering handoff](SESSION_HANDOFF_2026-12-17_REALITY_CHECK.json). This review supersedes the earlier recommendations for W only. Historical evidence retains its original scope.

### What to fix first

| Order | Missing acceptance condition | Implementation and failure boundary | Required independent result |
|---|---|---|---|
| 1 · critical | A standing rule has its own journal. Does the next agent see its debt? | RC-72 joins a bounded verified standing prefix to agent reads. Preserve unavailable and indeterminate separately, retain current grants and refuse a mixed prefix. | RC-T65 checks absent, empty, torn, accepted, verified and changing histories against status, compact, follow and resume. Measure bytes and work at the same anchor. |
| 2 · critical | Can the operator back up the site just commissioned? | RC-73 selects the native layout before acquiring locks. Keep old formats readable, freeze the complete closure, fence the destination and refuse omissions. | RC-T66 loses the original site after backup. A second host must recover identical ranges, rights, gaps, holds and alert debt with no duplicate send. Measure loss and time to useful recovery. |
| 3 · critical | Can certified facts and protected alternatives actually affect a decision? | RC-74 connects the certified builder, absence and frontier contracts to the normal capsule and plan path. Keep uncertainty when the budget is insufficient. | RC-T67 changes one witness at a time. A second reader checks the protected set and exact action classes before and after hydration, transfer and expiry. |
| 4 · major | Can an owner select the reference receivers through the service? | RC-75 binds approved UDP transport and explicit TCP fallback to RTSP. RC-76 binds the negotiated Linux video mode to a supervised UVC source. Preserve TCP defaults, device scope, cancellation and audio-off. | RC-T68 and RC-T69 prove negotiated packet or device identity through retained frame, gap and cold replay. A node name or isolated receiver cannot meet either test. |
| 5 · major | What does one sustained camera-day cost? | RC-77 adds a measured, bounded collector to the perf and soak paths. Keep raw counter validity and record thermal throttling and missing periods. | RC-T70 integrates power against admitted work, idle and censored intervals. Refuse a scheduler trace submitted as measured energy. |
| 6 · major | Can a reader distinguish a cancelled decode from lost evidence? | RC-78 preserves typed stop reasons and retry boundaries across recorded inspection. Keep existing deadline and custody checks. | RC-T71 cuts before and after publication and verifies that only a newly authorized read can recover the exact prior evidence. |

### What the backlog covers

The baseline export contains 2,075 records. One is a tombstone. Of the rest, 1,420 are closed, 631 open, 15 in progress and 8 explicitly blocked. The graph reported 226 actionable issues. Dependency blocking is broader than the eight explicit status labels. The 250 numbered FSS tasks have 208 closures. The Phase 3 checkmarks in ROADMAP.md also need reconciliation with the WP-175 series, where only 14 of 50 were closed. These counts describe work organization. They give no estimate of success on an unseen site.

**Finishing the previous backlog would still leave a gap.** Every goal and scenario had an owner. Literal searches alone missed shorthand for GOAL-016 and NS-14 in active tasks. Review of the earlier acceptance conditions found no requirement to pass each of the seven paired tests above. In particular, the closed RC-08/T07 and FSS-243–245 results permit reference implementations to pass while the installed path never calls them. RC-69 covers encrypted archive recovery and RC-55 covers incident continuity. Neither proves restoration of the native site and its separate standing journal. RC-58 validates measurement evidence but does not supply a meter. Public replay and correct retry after interruption require different observations. Extending the existing tasks with these proofs leaves their prior release and field requirements intact.

### Goal-by-goal decision

The numbers follow §3.2 and the stable ID resolution registry, including the second 019 and 020 as 024 and 025. **Partial** means that a concrete subpath exists. **Unproven** means that the promised outcome depends on an absent measurement or demonstration. **Blocked** means that a prerequisite for claiming the result is currently known to be missing. No row earns full qualification. P0 concerns loss, unsafe interpretation or release validity. P1 concerns breadth, quality or cost. M is a bounded interface change, L crosses components and XL needs independent environments or longitudinal evidence. T numbers refer to RC-T issues in the bridge epic.

| GOAL | State | Priority · size | Implementation inspected in W | What would change the decision |
|---|---|---|---|---|
| 001 Interoperability | Partial | P1 XL | `fss-daemon/src/manifest.rs` selects six adapter kinds. TCP SETUP and separate UDP and V4L2 readers exist. | T63/68/69 must replay the negotiated tuple after a disconnect and refuse drift. Require independent devices under GATE-020/030 and exact proprietary tuples under 090. |
| 002 Source and timing | Partial | P0 L | `fss-packet`, `fss-pack` and daemon storage identify packets, media and durable roots. | T47/66/68 must compare original ranges, stream identity, wrap, uncertainty and gaps after restart. Swap the stream while keeping payload bytes. |
| 003 Live latency | Unproven | P1 L | `fss-dashboard` and the daemon expose live state. A transport timestamp stops short of display. | T58/70 need the same frame at exposure and display, including drops, stalls and throttle. Check LAN p95 against 750 ms. |
| 004 Calibrated mesh | Partial | P1 XL | `fss-geometry`, `fss-twin` and calibration commands accept constrained capture inputs. | T49 must withhold independent landmarks and later poses. Score uncertainty and abstention after lens and clock changes. |
| 005 Rare-event quality | Blocked | P0 XL | `fss-evaluate.rs`, the pinned detector and T14 synthetic cases lack a consented field denominator here. | T43, `fss-yslqz` and GATE-080 need disjoint property-days, held-out incidents, misses, adverse conditions, false alerts and calibration. |
| 006 Observability | Partial | P0 L | `agent_orient/coverage.rs` distinguishes historical evidence. The standing journal uses a separate reader. | T57/65/67 must preserve a frozen camera, missing history and an unobservable proposition through cold reads. |
| 007 Explanations | Partial | P0 L | `fss-event/watch.rs` and forensic explain link a recorded proposal to an event. | T47/48/67 need one live decision with competing explanations, common causes, exact versions and a counterfactual that changes it. |
| 008 Crash and retry | Partial | P0 L | Commissioning, ordinary effects and standing reconciliation have distinct recovery entry points. | T48/65/66 must lose a receiver acknowledgement and the source host together. Count sends independently. |
| 009 Privacy | Partial | P0 XL | `perception/privacy.rs`, storage privacy and redacted access exist. | T59/62/66 and SSO-12 must follow a revoked canary through copies, backups, transcripts, caches, lawful holds and erasure evidence. |
| 010 Physical cost | Unproven | P1 L | 41 operation-cost rows and a scheduler model leave actual thermal exposure unknown. | T50/51/70 must account for bytes, model work, retries, idle and loaded energy, money and operator effort at equal quality. |
| 011 Agent efficiency | Partial | P1 L | `compact_envelope.rs` supports priced bounded reads. | T52/55/65 compare full and compact decisions including failed hydration, resnapshots, authority loss and unresolved work. |
| 012 Determinism | Partial | P0 L | `fss-graph-algorithms/src/certified.rs` and `one_version_replay.rs` support replay checks. | T48/66/71 need independent reconstruction with pinned generations. Reject a valid witness for a different execution or interrupted read. |
| 013 Honest status | Partial | P0 M | `fss_cmd.rs`, registries, package aliases and site assets describe different surfaces. | T44–46/54/56 must derive scope from an installed build and refuse stale badges, proof roots and aliases. |
| 014 Degradation | Partial | P0 L | `supervisor_tick.rs`, observer queues and retained reads have limits. | T50/57/70/71 must preserve capture and expose gap, cancellation, saturation and drain separately under one load. |
| 015 Deployment learning | Unproven | P1 XL | `fss-search/src/memory_guard.rs` and feedback provide inputs. | T60 must show incremental benefit on untouched later sites, including adverse feedback, without enabling a policy. |
| 016 Extensibility | Partial | P0 M | Model IR, adapter manifests and compatibility identities have bounded reference tests. | T45/63/68/69 require old readers, explicit refusal and unchanged defaults across new transports and packaging. |
| 017 Local release | Blocked | P0 XL | `scripts/qualify.sh` requires a clean, fully bound source and controlled hosts. W fails that prerequisite. | T46/51/53/64 require native Linux, Darwin and Windows installs, rollback, signed provenance, matching dependencies and complete DSR evidence. |
| 018 Research | Partial | P1 XL | `fixtures/evaluation/cli-smoke` and the public night recording allow repeatable exercises. | WP-140 and T43 need consent, independent labels, exclusions, variance, reproducible baselines and retained failure cases. |
| 019 Legibility | Partial | P0 M | `agent_orient/snapshot.rs` and status assemble different inputs. | T55/65 compare one operation across all authorized surfaces while the journal changes. |
| 020 Cognitive economy | Unproven | P1 L | Orientation has compact and full representations. Byte savings alone cannot establish decision quality. | T50/52/61/70 need paired missions, charged retries and noninferior safety, calibration and completion. |
| 021 Decision discipline | Partial | P0 L | Three world, absence and frontier modules have limited consumers. CLI serialization supplies an empty absence array. | T61/67 must retain a protected world through reranking and invalidate a prepared plan when the evidence changes. |
| 022 Continuity | Partial | P0 L | `session_cmd.rs` offers handoff and resume. | T48/65/66 must reconstruct budgets, unverified alerts, rights expiry and missing objects on a second host. |
| 023 Multiple agents | Unproven | P0 L | Scenario receipt verification checks recorded histories. | T48/65 need concurrent independent readers and competing principals, one commit, visible dissent and no transfer of authority. |
| 024 Epistemic ergonomics | Partial | P0 M | Capsule, views and hydration are concrete paths. | T52/55/67 must preserve redactions and contradictions at the exact anchor or explicitly invalidate it. |
| 025 Accretion | Unproven | P1 XL | `memory_curation.rs` supports reviewed memory. | T60 must separately test later usefulness, abstention and rollback, with original decisions replayable unchanged. |

### Make the handoff fail in a way a second operator can detect

Use one privately generated camera sequence, a sealed schedule of source frames and gaps, a receiver that counts deliveries outside FSS, an empty restore destination and a second restricted reader. Freeze the site, firmware, calibration, model, policy, view, grant, source, dependency and binary identities first. During a camera freeze, stage an archive and let the receiver accept a notification. Lose its acknowledgement, cut power at each publication boundary, revoke the reader's original-media grant and then lose the first host. Restart from independent custody. The successor must report what could have been seen, what was lost, which worlds remain, whether the alert may have arrived, what is retrievable and the cheapest permitted next observation. Allow an explicit refusal when evidence is insufficient. Keep the same challenge under a smaller budget and through a second handoff.

| Scenario | Current boundary | Independent test and decisive failure |
|---|---|---|
| NS-1 | Unproven perimeter detection | T43/61/67. Vary lighting and dependence between cameras. Reject double-counted support or unjustified certainty. |
| NS-2 | Unproven benign trip | T43/47. Keep a resident and unrelated motion separate without persistent identity. Count nuisance alerts per exposed property-day. |
| NS-3 | Partial coverage | T57/65. Freeze pixels while packets advance. Any absence statement across the freeze or ignored loss on resume fails. |
| NS-4 | Partial tuple handling | T63/68/69. Change firmware, device or selected mode on reconnect. Preserve the old generation and quarantine the new one. |
| NS-5 | Partial calibration | T49 and GATE-100. Use separately authorized manual captures. Withhold landmarks and require bounded residuals or explicit unsupported scope. |
| NS-6 | Partial archive | T62/66. Interrupt completion and remove local custody. Fail on any visible root with a missing, wrong or unreadable child. |
| NS-7 | Partial explanation | T54/71. Read the same event after a stopped inspection, then revoke export. Reject silent evidence substitution. |
| NS-8 | Partial deletion | T59/62/66. Trace a held derivative and a revoked original through remote copies and restored indices. A hidden blocker fails. |
| NS-9 | Partial orientation | T52/55/65. A cold reader with one small request must see the gap and possible alert or an explicit limitation. |
| NS-10 | Partial investigation | T61/67. Withhold one decisive witness. Require the remaining protected alternatives and the price of distinguishing them. |
| NS-11 | Partial resumption | T48/65/71. Expire one grant between preparation and continuation. No automatic execution or silent cursor advance. |
| NS-12 | Unproven coordination | T48/65. Race two principals, require a single terminal proof or explicit uncertainty and preserve dissent. |
| NS-13 | Unproven learning | T60. Compare reviewed memory and no memory on the same sealed later missions. Include failures and reversals. |
| NS-14 | Unproven takeover | T48/62/65/66. Withhold both the receiver acknowledgement and a provider result. Any duplicate dispatch or inferred retrieval fails. |
| NS-15 | Unproven choice of probe | T61/67/70. Exhaust the bounded alternatives, then remove a cheap probe through a permission change. Reject an infeasible or dominated action. |

**Order work by what it proves.** In parallel, recover a reproducible build (RC-51–53/60), establish alert visibility (72), prepare a native backup (73) and connect the bounded world proof (74). T65 must precede the restored-debt comparison in T66 and the takeover in T48. T71 feeds public replay T54. T70 supplies actual cost evidence to T51. Adapter proofs T68/69 and decision proof T67 join the release inventory in T64. Keep a separate result for each missing hardware, consent or meter prerequisite. A simulated refusal can pass its own test while the corresponding product claim stays blocked. A failed transfer returns to reconciliation. No task authorizes a live send, a new camera or a release.

**Prevent a false pass.** Before each run, commit to the exact eligible cases and intervals. For each authorized operation compare the second reader's set of unresolved identities with the independently replayed set at the same prefix. Any missing, invented or doubled identity fails. When access is limited, compare only the permitted projection and check hidden counts for leakage. Enumerate all cuts through prepare, durable commit, receiver observation, acknowledgement, verification and restore. Swap in a valid receipt from another run. No cut may allow a second delivery for an ambiguous operation. Restore succeeds only when every required child verifies, every gap remains a gap, the predeclared last durable point is recoverable and dispatch is still fenced.

**Measure outcomes under equal exposure.** Calculate camera-minutes by integrating the number of admitted cameras over supported time. Report missing and throttled intervals separately. Compare gross joules and idle-adjusted joules over identical supported intervals. A reset, missing tail or zero denominator invalidates the corresponding rate. For paired full and compact trials, preserve exact mission outcomes and safety first. Then price bytes including hydration, I/O, retries, wall time, operator actions and accepted work. Bootstrap by independent property or deployment, keeping related frames together. For zero observed nuisance alerts over E independent homogeneous property-days, the one-sided 95% Poisson upper rate is −ln(0.05)/E. Zero exposure gives no rate. Report clustering, censoring and assumption failures. Use the registry's actual target, eligibility and uncertainty rules for any claim.

### Evidence from this review

| Check | Observation | Limit |
|---|---|---|
| C, local quickstart | Initialized generation 1 and configured the camera. Streaming, decode, retention, observation and verification all remained unknown. No dispatch attempt. | Positive evidence for honest setup. No media reached this fixture. |
| C, isolated journal mutation | On the same fresh root, missing, empty and nine-byte torn histories produced three distinct status responses. The torn case exited 7 with `ERR-STATUS-CORRUPT-001`. Pulse, compact Brief and agent Doctor each returned identical bytes across the three states and exited 0. Pulse reported zero open obligations. | Demonstrates a scope mismatch on C. The test contains no sent alert. W's `deployment_status.rs:410` reads the standing journal, while `agent_orient/snapshot.rs:170,691` reads ordinary effects and canonical repair obligations. T65 must check actual accepted and verified operations. |
| C, local backup plan | On a commissioned site, `fss-backup plan --allow-originals` exited 1 with `ERR-BACKUP-IO-001`. It succeeded on a recorded import under `reference-core-local-v1`. | `deployment_backup/io.rs:198` requires `objects/LOCK`, `objects/spool/LOCK` and `ledger/journal.fssj`. All three were absent on the fresh site. This identifies a layout boundary. No general backup failure or successful restore follows. |
| C, public after-hours recording | Two imports matched the expected identity. The 64-frame preview stopped at `retained_source:read` with cancellation text and `ERR-DECODE-SOURCE-UNAVAILABLE-001`. On a separate 12-frame window, preview found two candidates, approval published one, retry reported one already published, and query and explain returned the event. | The short window used its own proposal and produced a different event from the public example. Full replay remains unproven. `ingest/recorded_decode.rs:170` groups source errors. The run cannot establish why work stopped or that footage was lost. |
| C, bounded orientation | Pulse 1,408 → 33,035 bytes, Brief 2,309 → 46,179 and Epistemic Map 2,304 → 45,818. Hydration at the exact byte price reproduced each full JSON response. One byte under Pulse's price exited 5. | Empty site, same principal, CLI only. This tests price enforcement and byte equality. It cannot demonstrate semantic adequacy on an incident. |
| W, composition | `agent_orient/capsule.rs` composes a world envelope. `agent_json.rs:771` emits an empty `certifiedAbsences` array. Source references to the three named builder, absence and frontier types stayed within their three modules. | A conservative empty set is legitimate on unsupported inputs. T67 needs a positive admissible proposition and one decisive adverse mutation in the deployed path. |
| W, capture | The RTSP client in `rtsp/client.rs:710` requests interleaved TCP. The UDP session and Linux capture driver names were confined to `rtsp/udp.rs` and `adapter_uvc_v4l2.rs`. T07 checks receiver tests and video-node presence. | No verified service selection, sustained device stream or negotiated-mode replay. Retain the README's acquisition exclusions. |
| W, gates | The registry checker passed 116 invariants, 36 algorithms, 48 imports, 14 operations, eight views, 16 lanes, 41 costs and 248 schemas. The SLO audit reported 28 targets, one tombstone and zero achieved. The traceability script reported 533 identities and zero violations. | Registry consistency says nothing about execution coverage. The local perf script labels itself QL-PERF-001 outside the 16-row release registry. RC-60 must establish its exact owning evidence path. |

### Corrections to earlier priorities

* **Build and packaging.** R has 28 workspace packages, 49 binary targets and 1,242 integration test targets. W has 29 packages, three binary targets and 1,316 integration test targets. W supplies 46 legacy command names as hard links. The earlier literal missing binary counts did not reproduce on either tree. Run the exact target inventory and installed aliases before treating the migration as complete. The zero matches for `todo!` and `unimplemented!` in the production source scan also say nothing about reachability.
* **Quality and lane ownership.** The four T14 smoke tests passed. The synthetic runner explicitly consumes zero owner bytes and excludes field credit. RC-50 still needs a real positive and independent negative controls. Agent and threat lane scripts now declare formerly disputed steps. RC-60 still needs ordered execution, failure injection and verifier parity. Do not reopen fixed symptoms on the strength of a dated report.
* **Public scope.** The project homepage responded, while `/capabilities.json` and `/incidents/after-hours/` returned HTTP 404 during this inspection. W contains local assets. RC-61/T54 must check the actual built and deployed revision. Distinguish object-level archive primitives from recovery of a commissioned site in the README. Retain all codec, real-footage, network transport, reconstruction and native release exclusions.
* **Steering.** The highest-ranked graph items at this snapshot were deterministic replay, coverage and calibrated fusion. Start the first two with RC-72 and RC-73 so the same failure can be replayed through loss and takeover. The new tasks are children .124–.137 of `fss-rc-bridge-epic-tzu2o` in alternating implementation and proof order. All seven implementations were ready. All seven proofs waited for implementation. The updated graph had 668 nonterminal items, 233 actionable, 435 waiting on readiness and zero active cycles. No issue was closed by this review.

### Reproduction and stop conditions

The four T14 tests and the two tests compiled directly from `crates/fss-cli/src/multicall.rs` passed on W. The latter check the name inventory and invocation normalization only. The direct policy lane stopped on an unlisted file. A first Rust lane attempt caught this review's handoff link before the file existed. The retry cleared that check and stopped at the layered manifest, before Rust qualification. It recorded this review's two documents and eight concurrent scripts. The review supplies checksums for its documents only. Both the environment-only network seal and the dirty source prevent release credit. R's standalone CLI check and W's package build were stopped after roughly 40 minutes in dependency compilation on a shared host. The supplemental lane test sweep was interrupted as well. No fresh installed binary or complete test sweep resulted. The archived commit, shared source, cached CLI and control receipts remain distinct.

The [handoff](SESSION_HANDOFF_2026-12-17_REALITY_CHECK.json) identifies a local diagnostic bundle under `qualification-artifacts/reality-check-2026-12-17`. Verify its `SHA256SUMS` before use. From the repository root, put a fresh complete debug package in a new `bin` directory inside a private copy of the bundle. Run `python3 -B <copy>/standing.py bin`, `python3 -B <copy>/exercise.py bin quick film` and the separate `FSS_AUDIT_SEGMENTS=12 python3 -B <copy>/exercise.py bin film`. Inspect every case record, including failures caught by the diagnostic harness. The unsupported obligations query is a syntax control. It supplies no negative evidence. Re-run the registered commissioning lab with its matching daemon before asserting that a live accepted notification is missing from orientation. A changed source, grant, fixture, model, executable or packaging layout requires a new observation. Do not promote these diagnostics into a release receipt.

## December 14 review of the published tree and local changes

**Keep the reference label.** The most useful question for a homeowner is whether a particular alert can be traced back to a particular recording, after a crash, with the gaps and alternative explanations still visible. The repository contains substantial pieces of that workflow. The published source, local tests and field evidence do not yet establish it for an installed system.

### Follow-up review of the same source snapshots

**Decision.** Use this build to reproduce recorded incidents in an isolated lab. Keep owner footage scores, live response guarantees, backup recovery, agent equivalence and release promotion unqualified. The strongest new result is a successful replay of the public staged incident through a single executable. The most consequential new failure is that two local qualification scripts disagree with their own verifiers.

The follow-up below uses H for local commit `87a7b66b8`, R for published commit `5381deb43`, W for the shared checkout and C for the previously hashed debug binaries of unknown revision. The initial December 14 results and tracker counts are retained below for comparison. See the [handoff](SESSION_HANDOFF_2026-12-14_REALITY_CHECK.json) for exact inputs, tests and review scope.

| Boundary | New observation | Action and proof |
|---|---|---|
| Recorded incident, C | I copied only `fss` into an empty executable directory and used the staged `website/public/watch/night-digest/after-hours.mp4`. All 11 calls in the corrected trial returned zero. Import replay reported the same existing identity. All 64 frames decoded. The analysis digest and first proposal matched the retained demo. The preview yielded three candidates. One local publication succeeded and a repeat yielded zero new publications and one already published. Fresh query and forensic explanation returned the original event ID. A final verification recovered the input digest without mutation. | This is a working recorded path. Keep the exact source as a positive control. In T54 and T64 compare identity, proposal, publication, coverage and refusals across an isolated installation. No real alert, physical presence, calibrated detection or continuous coverage follows. |
| Public delivery | The homepage and its `#status` anchor were present. Both URL spellings of [the incident](https://franken-surveillance.com/incidents/after-hours/) returned the site's 404, as did [the capability artifact](https://franken-surveillance.com/capabilities.json). The [live status](https://franken-surveillance.com/#status) and `website/components/site/Status.jsx:15` say 27 registered graph algorithms. H's registry check counted 36. Neither catalog size proves certification. | RC-61/T54 checks rendered claims, executable inventory and actual routes against one frozen build. Separate the size of the registry from the size of any verified subset. Publish no website or release from this review. |
| Presentation, W and C | `crates/fss-cli/src/unified/domains.rs` has 70 named verbs in 15 domains including five observer verbs. All 70 help probes exited zero. Migration returned domain-level help. The capability literal and its test in `fss_cmd.rs` still say 65 verbs in 14 domains. Thirty-two entries delegate, two use a hybrid path and 36 are in process. | RC-52/T45 covers target selection, stale sibling and clean package behavior. RC-61/T54 covers the advertised counts and runnable demo. Help is evidence of parsing only. |
| Agent protocol | I called every registered MCP tool on a disposable synthetic site. Open, orient, follow, query, investigation listing, handoff and same-session resume succeeded. Five missing-object controls for explain, plan, commit, wait and cancel were refused. Feedback without evidence returned invalid parameters. Doctor returned `fss.doctor.v1`, as its MCP description says. `architecture/agent_operations.json:379–390` requires the universal envelope. The earlier initialization **requested** 2025-11-25 and **negotiated** 2025-06-18. I repeated with 2025-06-18. | RC-62/T55 must resolve the documented legacy diagnostic and the registered operation without granting repair authority. No successful external effect was attempted. |
| Warm stdio control, C | In one local server I interleaved 41 further Pulse and 41 events calls. Nearest-rank p95 was 136.045 ms and 136.085 ms respectively. Full line sizes were 35,649–35,650 and 25,003–25,004 bytes. The 100 ms query target merits investigation. | The first page came from an empty site with debug code on a shared host. The result includes IPC. Preserve it separately from the earlier cold processes. It cannot settle the reference-scale SLO. T51 needs warm native measurements at the specified workload. |
| Qualification, W | `scripts/lanes/agent.sh:340` emits `agt-03b-slo-core-qualification`. `threat.sh:345` adds `thr-05b-slo-alert-qualification`. Their listings and standalone verifiers expect eight and seven steps. Their runners declare nine and eight. Both verifiers accepted synthetic records matching the older short lists and refused the current order with exit 2. H and R had matching orders. | RC-60/T53 requires exact ordering, actual commands and provenance. The controls tested shape on disposable records with no executed stages. A verifier accepting a shape confers no qualification. Neither added step may be dropped. |
| Tracker and registries | W's `scripts/traceability_matrix.py` reported 533 identities and zero violations. It covers 250 seeds, 116 invariants, 48 imports, 50 dependency rows, 39 tests, 16 lanes and 14 gates. Goals, North Stars and SLOs are outside this set. | RC-63/T56 extends traceability while preserving the existing test and stable identity rules. A green matrix alone cannot decide readiness. |

**Backlog coverage at the second intake.** All 250 seed IDs had distinct titled owners. Of these, 198 were closed, 50 open and two in progress. In WP-175 alone the split was seven closed, 42 open and one in progress. The closed evaluation harness FSS-080 still directly depended on open FSS-078. The W roadmap checks off the agent operating layer even as specific operating contracts remain open. A closed fixture or a checked box should convey its tested scope. I also found owners for 21 work packages, 61 DOC rows, 20 numbered observer tasks, 24 numbered footage tasks and the 14 gates. Of the 28 active SLOs, 25 had explicit “Qualify” titles, all closed. The registry still counted zero achieved. Three other targets have separate reconciliation and RC work. The tracker forecast mixed 470,804 minutes of estimated work with a latest ETA on the same UTC day as its earliest. This is inadequate for staffing or a ship date.

**What is still outside the inventory?** The eight explicit exclusions in C are H.265 Main 10/RExt, interlaced or non-4:2:0 H.264, UDP RTP, UVC, real-footage evaluation, the agent protocol transport, authenticated remote MCP and property reconstruction. Treat local additions as candidates pending admission. The W roadmap also leaves manually piloted capture and the twin chain open. Preserve the current declared mode limits, operator flight boundary and device-specific rights. A repeated refusal on unsupported input is correct behavior until that tuple is admitted.

### What the existing tasks would actually settle

Read each row with the December 14 evidence and priority table below. The source line points to the [comprehensive plan](../COMPREHENSIVE_PLAN_FOR_FRANKEN_SURVEILLANCE_SYSTEM.md). “Partial” answers a specific question about the backlog **before the December 14 additions**. Even flawless execution of the named work would still need the additional acceptance check in that row. No top-level goal lacked an owner. Several narrower obligations lacked an explicit test. For goals 24/25 and scenarios 14/15, use the second occurrences resolved by `architecture/stable_id_resolution.json`. SLO names without a numeric suffix use `-001`.

| Goal and line | Testable promise | Existing work | Would it close? | Required observation beyond that work |
|---|---|---|---|---|
| 001 · L411 | Interoperate under exact owner authority | FSS-049, VIT-013/014 | Partial | Carry each approved mode and expiry through the first, interrupted and resumed capture. On a changed mode retain the last valid source and quarantine the new tuple. T63 and GATE-020/030/090/100. |
| 002 · L416 | Preserve source and timing truth | FSS-048/112/116, WP-030 | Partial | Bind packets, encoded source, epoch and capture interval. Reorder, wrap, lose and repeat them. Compare the exact missing intervals after recovery. T47/57 and SLO-INGEST. |
| 003 · L421 | Provide economical live operation | WP-060, GATE-040 | Partial | Join capture, presentation and drop counters for the same sequence while recording and analysis run. T58 checks p95 ≤750 ms and reports censored frames. |
| 004 · L426 | Calibrate a sensor mesh | WP-110/120, NS-5 | Partial | Fit only from the admitted calibration set. Hold out a view and clock, then shift one camera. Demand residuals and refusal after drift. T49 and SLO-CAL. |
| 005 · L431 | Detect rare events under an exposure budget | FSS-080/100, WP-140 | Partial | Score frozen event decisions on disjoint properties. Preserve misses, costs and censored exposure. T43 must reject every false field control before GATE-080. |
| 006 · L436 | Make missing coverage visible | FSS-244, NS-3 | Partial | Remove a frozen source from effective coverage while packets still arrive. Require the blind interval in query, follow, replay and after reconnect. T57 and SLO-CONTINUITY. |
| 007 · L441 | Explain an event and its alternatives | FSS-084/222/223, NS-1/2 | Partial | Join causal evidence, changed assumptions, adverse evidence and common causes. A second reader must change the conclusion on a valid dropped-source ablation or explain why it does not. T48. |
| 008 · L447 | Recover without repeating effects | FSS-085/086, NS-6/14 | Partial | Cut after sink acceptance, before ACK and while a child is unpublished. Reopen as a new principal. T48/62 require one send, complete reconciliation or visible indeterminacy. |
| 009 · L452 | Enforce privacy and deletion across copies | FSS-037/133, SSO-12, NS-8 | Partial | Follow one revoked source through archive, search and memory. Distinguish deletion from hold and residual unknown copies. T59/62 and SLO-DELETE. |
| 010 · L457 | Control total operational cost | WP-070/175, RC-46 | Partial | Recompute all provider operations and agent work on one workload. A missing energy or supply price remains unknown. T50/51, SLO-COST-001 and 002. |
| 011 · L462 | Deliver bounded agent interaction | FSS-208/209/211, WP-180 | Partial | A new client must recover a quoted compact answer and resume follow after a committed gap. Reject silent view changes and unpriced fetches. T52/55, SLO-AGENT and FOLLOW. |
| 012 · L467 | Reproduce decisions deterministically | WP-010/170, FSS-199 | Partial | Freeze input separately, change one generation and substitute a valid foreign root. T48/64 require identical replay for the original and a specific rejection for the others. |
| 013 · L472 | Report only supported tuples and claims | DOC-027, INV-021/053 | Partial | Remove a route, proof, executable or tuple and observe exactly the affected claims withdraw from the site, CLI and registry. T45/54/56/63. |
| 014 · L476 | Maintain safe operation under degradation | WP-020/050, SSO-20 | Partial | Delay observation, deprive storage and freeze one camera independently. Capture continues within budget or declares loss. T47/57/58 require bounded drain and zero leaked work. |
| 015 · L481 | Learn without changing canonical truth | FSS-230–233, NS-13 | Partial | Compare a reviewed proposal with an unassisted cohort. Revoke a supporting observation and ensure the recommendation loses eligibility without rewriting history. T60. |
| 016 · L486 | Extend through narrow contracts | Closed GOAL-016, GATE-000 | Partial | Swap a schema owner, binary or step implementation without changing its name. Preserve legacy compatibility and refuse the substitute. T44/45/53/55. |
| 017 · L491 | Qualify a reproducible local release | FSS-200, WP-190 | Partial | Bind required native assets, independent downloads, platform and sibling closure to one manifest. A missing build, rehearsal or cross-revision receipt blocks promotion. T46/51/53/64. |
| 018 · L496 | Make benchmark results reusable | WP-140, FSS-236–238 | Partial | Replay precommitted splits and a baseline with the same observable opportunities. Publish negative trials and uncertainty, including insufficient support. T43/60/61. |
| 019 · L501 | Present one legible situation | FSS-206/207/243, NS-9 | Partial | Compare the initial capsule with the ledger and outstanding obligations while the head moves. Keep one basis or return a resnapshot. T52/55 and SLO-AGENT-ORIENT. |
| 020 · L507 | Lower complete task cost | FSS-216–219/237/238 | Partial | Charge failed expansions, tokens, operator burden and abstention. Compare against a blinded full-context arm. T50/51/61 require noninferior safe decisions. |
| 021 · L513 | Preserve knowledge and high-loss alternatives | FSS-244–249, NS-10 | Partial | Force a benign top label and exhaust budget. Keep a high-loss residual, its contradiction and an admissible stop decision through compression and handoff. T48/52/61. |
| 022 · L519 | Retain reusable experience across interruptions | FSS-228–232, NS-11/14 | Partial | Restart without conversation. Recover dissent, spent costs, expired rights and the unresolved operation before any effect. T48/60 and SLO-AGENT-HANDOFF. |
| 023 · L525 | Coordinate independent principals | FSS-225–227, NS-12 | Partial | Race readers and two writers with an expired fence. Preserve separate revisions and disagreement. T48/64 require a single effective writer and no authority inherited from a claim. |
| 024 · L531 | Recover exactly the needed evidence | FSS-211/212/250, NS-7/9 | Partial | Try each advertised handle in a fresh process with declared inputs alone. Require exact scope, view and budget or an actionable refusal. T52/55 and SLO-AGENT-COMPRESSION. |
| 025 · L538 | Improve later missions safely | FSS-232/233/236/237, NS-13 | Partial | Hold out later missions, retain harmful outcomes and disable a promoted procedure. Require measurable benefit without worsening safety, privacy or recovery. T60 and SLO-AGENT-ACCRETION. |

### Scenario acceptance and order of work

For scenario N the existing proof owner is `fss-x4a.5.58.N`. The existing scenarios describe the target, but their completion alone cannot demonstrate the new cross-checks. Keep the old evidence for 4 and 5, whose owners are closed. Use the new proof tasks for the additional cases. Every row is conditional on the required rights and fixture availability. An unavailable field observation remains unproven.

| Scenario and plan line | Independent checks | Condition that can falsify the result |
|---|---|---|
| 1 · L564 Dim approach | T47/48/57 | Score an independently labelled occluded interval from two views, then alias their failure domain. Require degraded quality, coverage, calibrated corroboration or abstention and a new-reader decision replay. |
| 2 · L572 Routine activity | T43/48/60 | Pair an ordinary trip with concurrent unrelated motion. Check separate events, bounded local appearance lifetime and the observed benign denominator. No persistent household identity. |
| 3 · L579 Silent failure | T57 | Leave the transport healthy, repeat old images and then switch generation. Compare exact blind intervals with a static scene control. |
| 4 · L585 Firmware drift | T63 | Keep the last approved tuple. Change mode, clock and lease independently while capture is in progress. Require a stop or the approved degraded state, never implicit reauthorization. |
| 5 · L591 Manual installation | T49/63 | Use a recorded flight, withheld marker and clock offset. Compare calibration residuals and blind-spot uncertainty. Preserve unsupported results without any flight control. |
| 6 · L598 Archive interruption | T48/62 | Restart an upload after an uncertain acknowledgement. Compare published reachability before and after a fresh restore without the uploader’s spool. |
| 7 · L605 Overnight inquiry | T52/55/61 | Start at the earlier anchor. Reconstruct change, cause and contrary evidence from handles. Check export remains denied and price all reads and repairs. |
| 8 · L612 Privacy deletion | T59/62 | Enumerate expected copies before deletion. Include a held cross-event child and an unreachable archive. Require explicit surviving blockers in the restarted view. |
| 9 · L618 Cold orientation | T52/55 | Provide no conversation. Compare one bounded answer against current obligations, contradictory evidence and full context. Include a viewer with reduced rights. |
| 10 · L626 Hard budget | T52/61 | Preserve three explanations, quote one defensible probe and stop at exhaustion. Recompute protected worlds independently after every choice. |
| 11 · L634 World drift | T47/48/52 | Change policy, calibration and camera generation individually after handoff. Check the correct stale assumptions and reauthorization before any effect. |
| 12 · L642 Concurrent inquiry | T48/64 | Crash a claimant while a second principal reads dissent. Compare one winner, spent cost and the still-visible indeterminate effect on both readers. |
| 13 · L650 Learning | T59/60 | Compare later tasks with a withdrawn harmful example. Replay the old incident under the original generations and keep the same fingerprint. |
| 14 · L659 Cold host loss | T48/62 | Restart on a clean host after sink acceptance and before archive publication. Detect an extra send, inherited grant, stale cursor or missing child independently. |
| 15 · L668 Cheapest decisive probe | T50/61 | Enumerate admissible actions on a tiny oracle. A dominated or privacy-ineligible action may never win. Require an explicit wait or abstention when no probe improves the decision. |

**Execution order.** Own the source manifest, release verifiers and false field signal first. In parallel, build small controls for the rights, clock, custody, presentation, memory and decision boundaries. Before combining them, freeze the site file, admitted modes, packet sequence, endpoint permissions, oracle labels and expected event graph outside the writer. Repeat each control independently and keep the first failure. Then combine two failures that share a dependency. In particular, interrupt a notification while a storage child is pending, and change custody while a memory and an observer still refer to the same source. The separate reader must identify every remaining blocker without the original process, authority or conversation.

For the observer plan, preserve SSO-12 through SSO-20 owners for transcript, verification, standing watch, replay and learning. For the footage plan keep VIT-D6/D7 and the physical pilots as explicit external constraints. For the Blender plan, use withheld actual observations rather than generated forecast identities. For the agent plan use FSS-202–250, the resolved legacy IDs, the 14-operation crosswalk and eight views. Keep every intermediate outcome advisory until the existing owner records the required proof.

### Quantitative checks for the final comparison

* **Continuity and latency.** Compute the union of unsupported intervals per authorized cell, clipping to the common observation window and preserving correlated clock bounds. Count overlapping losses once. If an event source interval is [a,b] and rendering is [c,d], the conservative latency interval is [c−b,d−a]. Reconcile clocks before subtracting. Use nearest-rank p95 on paired observations. Carry missing presentations into the denominator and report an indeterminate upper bound if censoring could change the result. A received status message is insufficient.
* **Decision quality.** Before opening held-out evidence, enumerate the tiny finite worlds, action costs, protected losses and authorized observations. For a probe compare the best admissible loss before the probe with the probability-weighted best remaining loss after each possible outcome. Keep cost dimensions separate unless the objective explicitly prices them. With interval probabilities compute lower and upper improvements under the same constraints. An overlapping interval cannot justify strict dominance. Check a dominated decoy, an equally priced duplicate view, correlated sensors and no feasible probe. Use the registered tie-break on exact ties.
* **Learning.** Compare the same sealed later tasks with baseline, proposed and withdrawn procedures. Resample properties first, sessions second, keeping all arms of an episode together. Predeclare scoring, safety limits, support and stopping rules. A privacy or authority violation disqualifies a proposal before averaging. Unknown support stays unknown. Show both adverse and beneficial differences.
* **Independent publication.** Compute the required reachable set from the precommitted input graph. Compare the reader's verified child identities and declared omissions to that set, including the empty-set control. Check epoch, rights and source equality before considering timing. Preserve the difference between a pending multipart child, a published root, an independently readable root and a verified scheduled sample. Confirm the released program can recover the same signed intention without copying a grant.
* **Whole-system decision.** T64 joins all 25 goals, 15 scenario verdicts, 14 gates, 16 registered lanes and 28 active targets at one source and workload scope. Keep the privacy tombstone. Detect incompatible evidence, list missing and blocked rows and produce the next admissible diagnostic. A pass count, an alert acknowledgement or a synthetic matrix cannot substitute for a required observation. The default run is an offline engineering check. The native DSR release authority remains unchanged.

### What held up across processes

The same staged incident survived a new root and a new reader. I first passed an unsupported `--site` flag to `query` and got exit 2. The corrected run used `--root` for the read. After the shared binary directory changed, I copied and hashed a second pair of executables (C2) and ran the whole sequence again. Both pairs have unknown source revisions. The controls compare behavior and cannot identify a change in H, R or W.

* In the C2 run, the event was absent from the committed index before publication. Import, analysis and the first approved proposal matched the staged fixture. Only one event was published across two approvals. CLI and MCP returned the same principal, contract, input and basis anchors, view, coverage, evidence handles, event ID, payload digest, decision digest and fingerprint for both the query and forensic explanation. Both top-level output anchors were null. The result anchors were also null. Neither comparison earns credit for an emitted output anchor. The final source verification reported no mutation. The staged film establishes neither continuous capture nor physical absence.
* MCP accepted feedback with a proposal as supporting evidence and resumed the same session from handoff. This establishes acceptance and session identity only. Whether every evidence handle resolves under changed rights remains open. In a separate empty site both interfaces returned events and sources and refused cameras, holds and privacy masks with `ERR-CAPABILITY-DENIED-001` under the same principal. A refusal cannot establish that a handler is missing.
* C2 CLI `doctor --json --envelope` returned AOP-014. Default CLI and MCP doctor returned the standalone diagnostic. The missing check is how the registered operation is reached consistently, preserving compatibility. Keep both paths in T55.
* With C2, 41 more pairs had p95 of 109.700 ms for Pulse and 89.912 ms for events. The two query samples fall on opposite sides of 100 ms. Binary identity and host load varied. No speedup, regression or achieved target follows. Run a fixed build at the declared scale with a predeclared latency boundary, cold and warm populations, failures, and concurrent work accounted for.

### New work and independent proof

The 25 goal verdicts remain **17 partial and eight unproven**. Across 15 scenarios, nine are partial and six unproven. The recorded route above is **working within the staged scope**. No complete goal qualifies on that basis. A coverage gap here means that no prior acceptance condition I found would uniquely catch the stated error. Examples include the current omitted lane steps, stale public routes, and an apparently complete mission assembled from unrelated sources. Existing subsystem ownership remains in force.

The table extends the original ten pairs under `fss-rc-bridge-epic-tzu2o`. Each test waits for its implementation. Size estimates indicate relative scope, from a bounded contract change (M) to cross-process integration (L) and multi-system recovery (XL). They are planning estimates. Each implementation requires unit tests. Every proof task specifies a separate noninteractive end-to-end runner and redacted structured logs with expected and observed outcomes. Those runners remain to be built.

| Pair | Suffixes | Priority and size | Independent acceptance and additional ordering |
|---|---|---|---|
| RC-60 / T53 | .100 / .101 | P0 M | Check listed, executed and verified identities and measured work. Reject stale orders and empty diagnostic evidence. T51 also waits for T53. |
| RC-61 / T54 | .102 / .103 | P1 M | Compare rendered routes, advertised and runnable verbs, packaged siblings and the recorded demo. T54 also waits for T45. DOC-027 waits for T54. |
| RC-62 / T55 | .104 / .105 | P0 M | Replay doctor with and without the envelope, under reduced authority and after restart. DOC-013 waits for T55. |
| RC-63 / T56 | .106 / .107 | P1 L | After T46, remove one owner, stale proof or legacy occurrence mapping. Identify exactly which claims lose support. |
| RC-64 / T57 | .108 / .109 | P0 L | Distinguish a frozen image stream from a quiet scene through a restart. NS-3 waits for T57. |
| RC-65 / T58 | .110 / .111 | P1 L | Recompute the end-to-end interval and censoring for a known frame under contention. Include stale rendering. |
| RC-66 / T59 | .112 / .113 | P0 XL | Follow a shared child through revocation, hold, unreachable storage and resumed deletion. NS-8 waits for T59. |
| RC-67 / T60 | .114 / .115 | P1 L | Compare sealed later episodes before and after withdrawal without changing prior facts or grants. NS-13 waits for T60. |
| RC-68 / T61 | .116 / .117 | P1 L | Compare the offered probe with exhaustive admissible choices and preserve protected losses. NS-15 waits for T61. |
| RC-69 / T62 | .118 / .119 | P0 XL | Restore encrypted children from independent custody after ambiguous completion and key rotation. NS-6 waits for T62. |
| RC-70 / T63 | .120 / .121 | P0 L | Reconnect after a rights, firmware or mode change. Keep historical access distinct from a new grant. |
| RC-71 / T64 | .122 / .123 | P0 XL | Start after T48, T51 and T53–T56. T64 also waits for T43, T49, T50, T52 and T57–T63. Withdraw required inputs individually and compare each loss with the declared scope. |

**Start with RC-50, RC-51 and RC-60.** They address invalid field credit, source admission and lane verification. In parallel start RC-52 and RC-53 for reproducible installation and closure. Preserve the incident path through T44 → T47 and T45 → RC-55 → T48. T64 has all 43 other new items upstream, including all 21 earlier proofs. It consumes the results without changing DSR policy. The broader project ranking also highlights graph mechanism admission, complexity witnesses and FSS-200. Those remain important, but a rehearsal cannot resolve a false positive in its own evidence.

**Final tracker check.** Across the two December 14 passes the delta is 44 open tasks, 44 parent links and 61 blocking links. Fourteen earlier issues gained dependencies. No existing status changed. The final export has 724 open, ten in progress, eight explicitly blocked, 1,329 closed and one tombstone. Both cycle checks found zero. Of 222 items in the `bv` plan, 39 are open epics and ten are in progress outside `br ready`. Ten of the 173 ready entries already have assignees. The remaining 163 are claimable in the plan. All 16 new starting tasks are in both sets. The 520 nonterminal items outside the plan are a separate count from the eight explicitly blocked. Recheck work claims at pickup.

**Review scope.** The documentation census covered 750 Markdown files and 177,316 lines at the second intake. It combined full reads of the central instructions, README and comprehensive plan with programmatic indexing and targeted review of supporting material. Counting a reference supplies no proof of correctness. The three revisions added the goal-by-goal comparison, scenario failure checks and quantitative decision rules. Five refinement passes checked coverage, prerequisite reachability, positive and refusal controls, measurement methods, and agreement of the final tasks and graph. The last pass found no further missing pair or ordering edge. The local diagnostic index is `qualification-artifacts/reality-check-2026-12-14/follow-up/index.json`. The handoff records the hashes and limits in case those local files are unavailable.

**Concurrent work after verification.** The numbers above describe the export immediately after the review edits, identified by `0dc0fb7cea27…`. A later read showed FSS-206 closed and FSS-207, FSS-211 and FSS-243 in progress. FSS-207 then also closed. These changes belong to other work. The second triage sample still showed all 16 new starting tasks as claimable. Neither an intervening closure nor this report qualifies the changed source.

## Earlier December 14 intake and original ten pairs

These observations and counts refer to the first intake. The follow-up above supersedes its tracker totals and extends its proof requirements.

### Three different answers to “does it work?”

| Scope | What was examined | Decision |
|---|---|---|
| Local commit H | `87a7b66b8`, 28 packages, 49 binaries | Policy and manifest passed. The full lane stopped at two stale schema test expectations. |
| Published Git snapshot R | `5381deb43`, both origin branches at sampling, 12 commits ahead of H | Treat new observer work as a separate candidate. The full lane refused eight unregistered digest domains. |
| Shared checkout W | H plus pre-existing changes, 29 packages, three binaries | Evaluate packaging changes and experimental proofs separately. A working directory cannot supply a clean release receipt. |

No version tags appeared in the remote `v*` query. The GitHub release listing returned an empty array. That says nothing about private installations or deployed website freshness. The machine registry assigns **16 lanes** to local qualification. Each is still `specified`. The H audit of `registries/SLOS.md` counted **28 targets, one tombstone and zero achieved**. No goal below earns unrestricted field or release credit.

### Start here

1. Guard against the false owner-corpus pass before interpreting any accuracy claim. Preserve the pending state when there is no admissible evaluation.
2. Make one exact source archive pass the original qualification checks. Reconcile the observer changes and command packaging in that archive. Keep the old proof receipts as history.
3. Drive a single synthetic incident into custody, observation, decision, effect uncertainty and recovery. Prove the identities with a second reader that never saw the setup. Keep performance and real-world quality claims separate.

### Reproducible failures

**Field results can be overstated.** W only, `scripts/e2e/rc_t14_real_footage_gauntlet_e2e.sh:71–84,97–100,114,151–156`. The CLI always consumes the small smoke TSVs. The summary uses directory existence to award full owner-corpus status. The input hash covers a path literal. The following experiment ran just the unmodified final Python block against a copy of the earlier seven-row diagnostic log, then repeated it with seven copies of row one. No footage or private directory was supplied.

| Value passed for corpus | Original rows | Duplicate rows |
|---|---|---|
| Omitted or nonexistent | Pending | Pending |
| Empty temporary directory | `passed_full_owner_corpus` | `passed_full_owner_corpus` |

The earlier retained summary correctly said pending. The defect concerns what the summary accepts. Quarantine this status as a field signal. Require bytes actually read, valid consent, a precommitted split and a complete set of distinct trials. A synthetic exercise should still be runnable with no field inputs. RC-50/T43 tests the refusal independently of the corpus acquisition ticket.

**Observer history fails policy in R.** The eight canonical preimages belong to `crates/fss-reference/src/agent_report_catalog/window.rs:125,145,158` and `window_result.rs:46,117,133,277,286`. They cover the index, each entry, lifecycle, scope, selection, stream, request and decision. Register them under their true owner and lock vectors against substitutions. Running `python3 scripts/manifest_audit.py` separately also found three changed files under `crates/fss-reference` (`src/observer_cognition/mod.rs`, `src/reference_deployment/constants.rs`, `tests/reference_deployment_contract.rs`) and an omitted `src/observer_cognition/retained.rs`. Review these additions before updating the layered manifest. H passed both checks. RC-51/T44 must preserve complete-mode cursors and verify the new windowed path.

**The three-binary migration missed callers.** W rejects `cargo build --locked --offline --bin fss-infer` with exit 101. The unified command map and `legacy_bins.rs` still contain a detector implementation. Cargo target selection fails before that dispatch. Across `scripts/**/*.sh`, 81 literal `--bin` selections on non-comment lines in 20 scripts name 43 distinct absent targets. H and R each had zero such references. This is a candidate list, not 81 observed failures. Start with `scripts/check_onnx_package.sh:44`, `scripts/check_reference_rust.sh:97` and `scripts/lanes/macos_parity.sh:154`. Also check the old library filters in T34, T35, T36 and T39 against the moved `fss-qual-sim` modules. RC-52/T45 requires positive evidence that the expected tests ran.

**A close reason can outlive its source.** Before new work, the local export had 1,329 closed, 680 open, ten in progress, eight blocked and one tombstone. The two Git exports each had 1,275 closed, 702 open, 15 in progress, eight blocked and one tombstone. Of 79 local bridge children, 76 were closed. The Git exports contained 52 children with 32 closed. Of the 33 local closed children citing literal Rust, shell or Python file paths under `crates/` or `scripts/`, at least one cited path was absent in 29 on H, 28 on R and five on W. Some moved during simulator extraction. Seven closed tracker rows have a direct nonterminal blocker. RC-53/T46 distinguishes a move from a missing deliverable and a reproduction from a historical receipt. Do not reopen or credit work from filename counts alone.

### What must survive a real incident

The strongest next experiment is one small site with two synthetic views, one clock uncertainty interval and one incident. Use the same exact recording and identity graph throughout. Make one branch lose visibility and another share a failure domain. A witness must explain both the decision and why a once-plausible alternative can or cannot be discarded.

* **Observer continuity.** R admits bounded masked derivatives through `supervisor_observer_input.rs` and `observer_producer.rs`. Retention uses `observer_retention.rs`. Its integration fixture explicitly seeds an accepted beat. The later readback handoff still lists witnessed adjudication, deletion and transcript disposition as open. W instead cites `ObserverOutcomeLedger` and different T18/T19 runners. Resolve the two histories without issuing a second observation. Trace an actual resident inference into a durable record. Revoke custody while queued, after inference and before reading. A historical beat cannot establish current activity. RC-54/T47 owns this join.
* **Real producers.** W's `appliance_capstone_e2e.rs:214–235,589–1035` constructs a synthetic camera and exercises multiple subsystems. The scenario verifier checks publication and ancestry, but `scenario_receipt_verifier.rs:2180,2414–2415,2847–2869` constructs named fixtures and can derive expectations from the bundle itself. Keep these useful unit controls. Independently freeze the input and planned outcomes before invoking the CLI. Bind the actual event, effect, archive and handoff to those inputs. RC-55/T48 supplies producer evidence to the existing T41 substitution test.
* **What the operator should see.** Kill the process after the test receiver records a request and before the sender sees its acknowledgement. Leave a staged archive child. From a different principal and cold process, obtain the original uncertainty, remaining budget, pending publication and expired authority before any reconciliation. Preserve a dissenting finding. The receiver must count exactly one send. No acknowledgement or frame is sufficient proof of delivery or continuing coverage.
* **Field decisions.** `bti_chain_qualification.rs:1418–1420,1504–1516` derives observation identities from a seed and explicitly guards against field promotion. The real forecast must be fixed before an authorized, independently timed later observation. Require an observable holdout, bounds on clock and pose error, measured prediction error and a refusal after drift. The synthetic route stays useful when the owner provides no field inputs. RC-56/T49 tests that separation.

The VIT site pilot still depends on rights, owner decisions and hardware measurements (`fss-vit-je36t.13`, `.14`, `.18`, VIT-D6 and VIT-D7). A validated plan or admission receipt does not establish physical recording. SSO-12/14/15/16/17/18/19/20 retain the transcript, watch, verification, probe, replay, evaluation, recurrent-state and integration work. These paths remain subject to privacy, cost and deployment authority. A lab trial grants no activation.

### How to tell whether the next change helped

Keep the first correct bounded replay as the oracle. A change that removes a protected world, merges independent clocks, spends an extra grant or loses a terminal transition fails before timing comparisons.

1. **Read cost.** In R, `window.rs:71–158` visits ledger deltas, builds a current map and reads every selected observer declaration before emitting a page. `window_result.rs:165–184` walks preceding cursor positions. With H eligible records and page size k, draining all pages can require roughly H × ceil(H/k) record validations at a stable anchor. This describes repeated work, not elapsed time. Compare 4,095, 4,096, 4,097 and 4,100 records at page sizes 1 and 32. Measure actual reads, bytes, allocations and verified prefixes. Consider an immutable checkpoint per authorized anchor only after a cost row and equivalence oracle exist. Include complete invalidation cost on deletion, reset or rights changes. RC-57/T50 owns this experiment.
2. **Scientific validity.** Freeze decisions and splits before seeing labels. Use properties as the outer resampling unit and sessions within property. Report each of 0.01, 0.05, 0.1, 0.5 and 1.0 false alerts per observed property-day with exposure, confidence bounds and explicit insufficient support. Compare paired sensor removal, shared-clock and failed-camera arms on the same events. Keep calibration, false-alert denominator, abstention and unobservable time separate. No precision claim follows from a seven-line receipt.
3. **Measured service.** Preserve the 28 active SLO identities plus the privacy tombstone. Assign each observation to its native workload, transfer, simulation, rehearsal or field scope before aggregation. A caller-supplied duration, a process launch time and a warm service latency measure different quantities. Report end-to-end p95 jointly from actual timestamps, including timeouts, censored work and costs. Never add marginal p95s. RC-58/T51 must reject an internally consistent synthetic release matrix from `fss-qual-sim/src/slo_release_001.rs:2104` as native proof. Only controlled DSR receipts can qualify a release.

### Vision checklist at this review

Use §3 of the comprehensive plan with `architecture/stable_id_resolution.json`. Each goal number N has an owner `fss-x4a.1.19.N` and each scenario N has `fss-x4a.5.58.N`. The table assesses the **whole promise**. PARTIAL means a narrower path exists. UNPROVEN means qualifying measurement is the missing decision. Severity and effort apply to the next experiment. The cited files are under `crates/` unless a script or registry is named. H and R share older paths, W denotes local additions. A test source is an inspection pointer. Only the execution section reports current pass counts.

| Goal | State | Priority / size | Evidence and next decision |
|---|---|---|---|
| 001 | PARTIAL | P1 XL | `fss-cli/src/quickstart_cmd.rs` reaches loopback. W's `adapter_uvc_v4l2.rs` and `rtsp/udp.rs` require actual mode, disconnect, drift and revocation trials under GATE-020/030/090. VIT-013 owns a measured standards pilot. |
| 002 | PARTIAL | P0 L | `fss-packet`, `fss-pack` and R's `storage/source_custody.rs` carry different identities. Reopen after packet loss, counter wrap and deletion. Reject a correct payload from a different stream in T47. |
| 003 | UNPROVEN | P1 L | Dashboard IPC and `fss-dashboard/live.rs` do not measure display latency. Timestamp the same frame through glass-to-glass display under load. SLO-LIVE-001 requires LAN p95 ≤750 ms. |
| 004 | PARTIAL | P1 XL | `fss-geometry` and `fss-twin` support calibrated hypotheses. T49 must score a frozen forecast on withheld exposures and invalidate a shifted pose. |
| 005 | UNPROVEN | P0 XL | `fss-cli/src/bin/fss-evaluate.rs` and W's T14 exercise scoring. T43, `fss-yslqz` and GATE-080 require real sealed denominators before any field threshold. |
| 006 | PARTIAL | P0 M | `fss-reference/src/agent_orient/coverage.rs` distinguishes historical and current coverage. Freeze one source during a graph update. T48 must retain the gap across process loss. |
| 007 | PARTIAL | P1 L | `commissioning_alert_contract.rs` and `agent_report_catalog/observer.rs` exercise separate evidence paths. T47/48 must expose the original disagreement and shared domains on the same event. |
| 008 | PARTIAL | P0 L | `fss-daemon/src/storage.rs` and T22 cover commissioning boundaries. T48 must combine lost ACK, crash, archive resume and verified cold read with no second send. |
| 009 | PARTIAL | P0 XL | `perception/privacy.rs`, `storage/privacy.rs` and SSO-12. Trace unauthorized pixel canaries, revocation and deletion across transcript, staging, caches and copies. Keep every blocker visible. |
| 010 | UNPROVEN | P1 L | `architecture/operation_cost_registry.toml` has 41 rows in H. T50/51 must reconcile physical reads, model work, energy, retries, storage and human effort on one workload. |
| 011 | PARTIAL | P0 M | MCP discovery succeeds on the cached pair. W's `compact_envelope.rs` gives commands that fail without context. T52 must recover the exact basis and original capsule within declared cost. |
| 012 | PARTIAL | P1 L | `fss-graph-algorithms/src/certified.rs` and W's `one_version_replay.rs` supply comparison points. T48 must reproduce the decision from source and exact generations with an independent reader. |
| 013 | PARTIAL | P0 M | `fss-cli/src/fss_cmd.rs` contains a literal inventory. T44–46 must reconcile Git content, buildable commands, status and the proof roots before changing any badge. |
| 014 | PARTIAL | P0 L | R's `observer_producer.rs` names backpressure, deadline and custody refusals. T47/50 must demonstrate continued capture while observers stall and history grows. |
| 015 | UNPROVEN | P1 XL | `fss-search/src/memory_guard.rs` in W and the feedback route support advisory use. NS-13 must show gains on untouched missions and preserve adverse feedback. |
| 016 | PARTIAL | P0 M | The closed six-seam fixture does not cover R's new unregistered preimages or W's changed packaging. T44/45 must preserve old identities and reject foreign owners. |
| 017 | UNPROVEN | P0 XL | Both full runs failed. T46/51 require native assets, download, independent digests, sibling closure, installer rollback and root-last DSR evidence. |
| 018 | PARTIAL | P1 L | `fixtures/evaluation/cli-smoke` and the lab cases are usable. WP-140 must retain exclusions, repetitions and independent property-level outcomes under consent. |
| 019 | PARTIAL | P1 M | Open returned a coherent anchor on the empty site. Exercise live invalidations, prices and outstanding obligations together across every view under GATE-115. |
| 020 | UNPROVEN | P1 L | T50/51/52 compare total task cost, including repeated scans and hydration. Require equal safety and noninferior task decisions versus full context. |
| 021 | PARTIAL | P0 L | The compact unobserved-activity residual survived. T48/52 must preserve protected alternatives when disagreement, cancellation, filtering and reranking occur together. |
| 022 | PARTIAL | P0 L | `fss-cli/src/session_cmd.rs` supports handoff and resume. T48 must reconstruct spent budget, expired grants and unresolved obligations on another host. |
| 023 | UNPROVEN | P0 L | W's `scenario_receipt_verifier.rs` checks sealed fixture histories. NS-12 and T48 must race actual principals under a single writer fence and preserve dissent. |
| 024 | PARTIAL | P0 M | `agent_orient` supplies frame, receipt and view. T52 must recover the exact authorized view after compaction or return a typed invalidation. |
| 025 | UNPROVEN | P1 XL | W's `memory_curation.rs` and NS-13 require a precommitted later cohort, costed comparison, reversal and no implicit policy promotion. |

**Would the old backlog finish the product? No.** All 25 goals and all 15 scenarios had owner rows. GOAL-016 and NS-4/5 were closed. The others were open. No entire goal lacked a row. Specific missing tests are more consequential than a missing label. No active task found in the pre-review descriptions required the empty-directory/duplicate-log distinction, executing the exact compact retrieval hints from a new process, the eight new observer identities or invoking every migrated caller on the installed three-binary set. The existing RC-T41, T14 and native release work still matter. Closing the new issues alone would also leave field and release work.

### Scenario checks that can change the decision

The dated December 12 results below remain historical. These are the current scenario-level dispositions. No scenario is credited beyond its tested scope.

| NS | State | Next falsifiable observation |
|---|---|---|
| 1 | UNPROVEN | Compare weak lighting, two genuinely distinct sources and one shared cause. Require calibrated abstention or a supported receipt, never a vote from the same evidence twice. |
| 2 | UNPROVEN | A benign trip and simultaneous unrelated motion must remain separate without persistent identity. Report false-alert exposure. |
| 3 | PARTIAL | Disconnect is observable. Verify repeated frames also revoke effective coverage during active ingest and after cold replay. |
| 4 | PARTIAL | Closed tuple fixture. Run a changed-mode or expired tuple through a real authorized provider and preserve the last good evidence. |
| 5 | PARTIAL | Closed calibration fixture. T49 requires independent landmark/time residuals from a manually captured sequence or a recorded refusal. |
| 6 | PARTIAL | Interrupt multipart transfer, observe uncertain completion, restore to an empty host and check each child before claiming retrieval. |
| 7 | PARTIAL | Reopen an actual overnight explanation from a scoped handle. A denied export must remain denied after hydration. |
| 8 | PARTIAL | A held original or remote derivative must survive in the blocker list. Verify closure again after restart and release of the hold. |
| 9 | PARTIAL | Empty-site orient worked. T52 must retrieve the promised view with a live conflict, a pending effect and limited authority. |
| 10 | PARTIAL | With three competing hypotheses, keep the protected low-probability world through budget exhaustion. Price the actual probe. |
| 11 | PARTIAL | Same-session resume worked. Change policy, camera and calibration independently, then prove stale assumptions cannot authorize a step. |
| 12 | UNPROVEN | Two conflicting writers and two readers must converge on one effect proof with no implicit authority transfer. |
| 13 | UNPROVEN | Re-run a sealed later task with and without a reviewed memory. Preserve the original replay and harmful-outcome denominator. |
| 14 | UNPROVEN | T48 must recover a possibly sent alert and a staged archive together, before any retry, in a different process. |
| 15 | UNPROVEN | Compare the chosen discrimination probe against exhaustive small alternatives under time, privacy, battery, energy and money limits. |

### What ran on December 14

The working README explicitly calls FSS an unqualified reference implementation. That remains accurate. It also describes cloud archiving as open near the top and lists encrypted multipart and restore support in the final inventory. Require the account, provider, restored object graph and deletion evidence before advertising an installed backup service. A storage primitive can be useful today without that evidence. Likewise, W contains new UDP and UVC sources while the capability list still withholds those claims. Test a packaged installation under the exact supported device and mode before changing either claim.

**Scope.** I read the workspace instructions and README, reviewed the comprehensive plan and indexed the secondary Markdown by headings, stable IDs and file digests. I followed up on the contracts, callers, runners, proof and status files most relevant to each promise. The census covered 748 files on H, 750 on R and 750 on W before this report. It was not a line-by-line audit of every secondary document or Rust module. A scan of 2,525 R source files under `crates/*/src` excluding filenames containing `test` found no literal `todo!(` or `unimplemented!(`. That misses absent wiring, self-confirming tests and unreachable paths. H's registry audits counted 116 invariants, 36 graph algorithms, 14 agent operations and eight views. Its schema constitution classified 74 of 233 declarations as implemented. The other 159 are declared only. These counts are inventories, never a product completion percentage.

**Clean source checks.** I exported each Git object separately with `git archive`, then ran `scripts/qualify.sh --lane full` with separate receipt directories on disk and the pinned nightly. The local host lacked an OS network seal and used environment restrictions. The archives reported unknown Git identity inside the receipt. The handoff records the exporting commits and trees separately. No DSR receipt was earned.

| Source | Current observation | What would change the decision |
|---|---|---|
| H | 19 steps passed, then `schema-validate-tests` failed. Two of 67 tests in `tests/test_schema_validate.py` at lines 955 and 1588 expect 1,518 domains. The validator counted 1,535. | Compare the exact owned names, encodings and mutation cases, then advance the correct pins together. R retained the same expectations. |
| R | Network and capacity preflight passed. Policy rejected eight observer encodings. Separate manifest and `cargo fmt --all -- --check` runs also failed. | Reconcile domain ownership, the four manifest findings and formatting. Repeat the original full lane from the chosen tree. Later gates remain unknown. |
| W | Selecting the removed Cargo target failed. The isolated T14 summarizer accepted two invalid inputs. | A real installed-command matrix and independent rejection of each invalid trial. No qualification was inferred for this mixed checkout. |

**Runtime controls.** The following results use pre-existing debug executables with hashes in [the engineering handoff](SESSION_HANDOFF_2026-12-14_REALITY_CHECK.json). Their source revision is unknown. The cached `fss capabilities --json` matched W's website inventory of 66 implemented entries, two partial, eight unimplemented and none qualified. It rejected the windowed observer option present in R. Neither a matching inventory nor the executable filename establishes build provenance.

| Exercise | Observed | Limit |
|---|---|---|
| Site planning | With the site fixtures and 250 pictures, the AVC/HEVC and AVC/JPEG previews were byte-stable across two calls each. At 257 the JPEG pair refused twice with `ERR-SITE-PLAN-001`, no partial plan and no created archive or pins roots. | Preview only. No device or credentials. |
| Empty site | `quickstart` configured a synthetic 160×128 source with no model. Streaming, decoding, retention, observation and verification all remained unknown. Doctor and status returned successfully. | Configuration and a reachable process do not establish coverage. |
| Real loopback | H's `scripts/e2e/rc_site.py` drove three RTSP PLAY trials of seven H.264 packets each. Both 160×128 controls admitted three frames. The 32×32 mismatch admitted zero. Each recorded a gap, zero active tasks and no leaked obligation at shutdown. | Includes a detector-pinned reconnect control. The last snapshot had zero events. No detection quality or delivery inference. |
| Standing alert | Two attempts using H's `rc_standing.py` stopped at `rc_site.py:325` with `invalid RTSP request` before notification. | The harness or executable mismatch remains possible. No conclusion about actual delivery. |
| Agent lifecycle | Opening a session matched the capsule basis and frame and compression anchors. Handoff and resume preserved the session. A one-token Brief request was refused with exit 5. | One synthetic site and principal. No cross-host or adversarial transfer. |
| Stdio MCP | Both schema modes listed exactly the 14 registered tools. Fourteen resource reads returned without errors. List responses were 11,593 bytes by reference and 146,452 inline, excluding the newline. | Discovery and schema retrieval only. No assertion of 14 complete live operations or a remote transport. |
| Prebuilt Rust tests | Scenario verifier 9/9 and twin chain 2/2. Appliance capstone 2/3. The third stage exceeded its 2,000 µs DBSP bound at 4,398 µs. Three further trials gave 9,661 µs, a pass and 2,218 µs. | Shared debug host under load, unbound test builds. Preserve all trials. Repeat on a controlled host before attributing a regression. |

**Compact output saves bytes but loses a way back.** On a fresh site with no coverage witness, compact Pulse preserved the protected unobserved-activity world, the coverage gap, denial of absence and the decision fingerprint in 1,295 bytes. Compact Brief was 2,422 bytes. Yet the emitted `fss orient --json` failed with exit 2 for missing root. Supplying just the root selected Brief and changed the fingerprint. The suggested capabilities call returned an inventory without the promised basis. Compact session open offered `fss session open --json`, which lacks a root and then a mission and denotes a write. See W's `crates/fss-cli/src/compact_envelope.rs`. A cold reader needs a priced read of the original object or a specific refusal before following any recommendation.

| Fresh process on the same empty site | Full stdout bytes | Median ms | p95 ms |
|---|---:|---:|---:|
| Pulse | 33,048 | 270.158 | 351.364 |
| Brief | 46,192 | 271.245 | 458.727 |
| Events query | 23,135 | 324.291 | 466.598 |

Each row used 11 invocations with identical output within the row, including the final newline. Nearest-rank p95 is the maximum at this sample size. Timings include process launch, storage and serialization. They cannot establish warm service latency, energy, field quality or total operator effort. The compact handles need a complete task comparison, including the cost of repeated reads, invalidation and repair.

**Focused tests on R.** I ran two locked, offline Cargo selections on the archived source. Across 20 integration targets, **285 passed, zero failed and one was ignored**. The ignored matrix-multiplication study requests an explicit release build. I also compiled four graph test files with the pinned `rustc --test` against R's own compiled libraries. All 27 passed. The handoff gives the test selections, individual counts and build boundaries.

| R area | Passed | Observed boundary |
|---|---:|---|
| H.264 / H.265 | 95 | 91 conformance tests and four mutation or truncation tests. Neither Main 10 nor interlaced capture earns credit. |
| Packet handling | 21 | AVC receiver and malformed-media suites. No device fleet inference. |
| Core | 66 | Acquisition recovery, investigation and registered agent operation contracts. |
| Ledger | 18 | Crash handling, current snapshot replay, durable batch ID reuse and the v1 evidence batch. |
| Model and fusion | 62 | Evaluation harness, executor invariants, fusion and ablation. Lab inputs only. |
| Geometry and twin | 23 | Clock drift, competing associations and calibration monitoring. No field reconstruction. |
| Graph, direct harness | 27 | Witness integrity, absence, bridge and atlas certification. No claim of full graph or query coverage. |

The additional cold application builds for R and W and the H T22 driver were stopped during compilation after more than half an hour on the shared host. Their build and downstream test verdicts remain unknown. A separate direct storage test attempt lacked linked dependencies. W's manifest also had eight unrelated digest mismatches and seven unlisted sources around the agent and orientation work. These require their own source review.

**Follow-up on T14.** I ran W's three statistical test files directly against W's compiled libraries. Six tests passed and produced six distinct diagnostic rows. I then executed the exact fixture arguments through the cached evaluator and the script's unmodified Stage 4 and 5 Python blocks twice. The 3,592-byte evaluator output had the same SHA-256 both times. Its own fields said `derived_only=true`, `threshold_activated=false` and `coverage_basis=caller_declared`. Omitting the owner path yielded pending. Supplying an empty directory yielded full credit. This mixed-build experiment isolates the summary defect independently of the older seven-row log. It earns no field credit.

### Work order and exit criteria

The shared tracker now has ten implementation and independent proof pairs under `fss-rc-bridge-epic-tzu2o`. Append the numeric suffix to that parent ID. Each proof depends on its implementation. The table lists additional prerequisites and the existing proof that now waits on the pair. An empty downstream cell leaves the experiment independently useful.

| Work / proof | Suffixes | Starts after | Required result | Existing dependent |
|---|---|---|---|---|
| RC-50 / T43 | .80 / .81 | Ready | Reject all six ineligible field controls while preserving synthetic diagnostics. | RC-T14 |
| RC-51 / T44 | .82 / .83 | Ready | Confirm exact registry membership, schema pins, cursor compatibility and manifest ownership on a single tree. | RC-54 and RC-57 |
| RC-52 / T45 | .84 / .85 | Ready | Exercise packaged commands and fail explicitly on zero matched tests. | GATE-110 and RC-55 |
| RC-53 / T46 | .86 / .87 | Ready | Recheck closure against a portable source and independently verifiable proof package. | RC-58 |
| RC-54 / T47 | .88 / .89 | T44 | Trace one observed beat through persistence, restart, privacy revocation and history. | SSO-20 and RC-55 |
| RC-55 / T48 | .90 / .91 | T45 and T47 | Bind the same incident, authorized local sink, gap, unpublished child and cold handoff. | RC-T41 |
| RC-56 / T49 | .92 / .93 | Ready | Score a prior forecast on a withheld observation or record the precise abstention. | GATE-070 |
| RC-57 / T50 | .94 / .95 | T44 | Price complete history and pagination against the same replay and invalidations. | |
| RC-58 / T51 | .96 / .97 | T46 | Reject simulated timing, censored trials and mixed-source native evidence. | GATE-120 |
| RC-59 / T52 | .98 / .99 | Ready | Recover each issued compact object with declared scope and no write, or explain its invalidation. | GATE-115 |

The three design reviews covered the incident chain, the quality and cost experiments, and what a new reader can recover. Five checks of the tasks addressed coverage, packaging and version identity, downstream dependencies, observed fault controls and final consistency. The final pass found no missing proof pair or dependency in this set. Each implementation includes unit checks and each companion requires a noninteractive end-to-end runner, explicit refusals, a separate verifier and redacted trial records. These are **open requirements**.

`br ready` exposed the six starting rows. `br dep cycles` and `bv --robot-insights` reported zero cycles. `bv --robot-triage` and `bv --robot-plan` agreed on 212 actionable items across the whole project. The tracker now has 700 open, ten in progress, eight explicitly blocked and 1,329 closed, plus a tombstone. Dependency readiness leaves 506 nonterminal items unavailable. The changes are 20 child links and 22 blocking links, including seven on existing issues. No previous status changed.

The project-wide graph gives high leverage to graph mechanisms and SituationCapsule composition. For a release decision, first remove the false field signal and restore a verifiable source. The next milestone is a single repeatable incident whose operator can still answer “what happened, what could we have missed, and could this notification already have gone out?” after restart. Only then use that scenario as the common workload for cost, calibration and installation comparisons. Preserve separate proof obligations for authorized devices, owner footage, deletion, provider restore and all controlled native targets throughout.

---

The remaining sections are earlier assessments. Their numbers, work queues and qualification observations belong to their stated snapshots.

## Extended review of e7940bd73 on December 12

**No release recommendation. Zero of the 25 end-to-end goals has enough evidence for an unrestricted working claim.** This describes the scope of proof. A great deal of specific behavior works. In particular, a real daemon process ingested loopback H.264, the complete twin test run passed 500 cases, and the tested planning commands produced deterministic previews. Those results have different input and authority boundaries.

The two December 12 source revisions have the same `crates` tree (`4c298093869d6d295a34b09d55d33dcc47e77a0d`). The follow-up repeated the locked build from a new archive of `e7940bd73`. It again failed at ONVIF line 933. The second export used **only** the four pre-existing file corrections named in the handoff. It built seven binaries. The runs below use that smaller control wherever CLI, reference or daemon was needed. None of those edits is part of this report. These samples overlap the earlier experiments. Do not sum them.

### What changed after tracing ordinary commands

| Boundary | Observed result | Consequence and owner |
|---|---|---|
| Site preview | Both checked-in AVC/HEVC and AVC/JPEG plans at 250 pictures were byte-identical on duplicate invocations. The mixed plan refused 257 with `ERR-SITE-PLAN-001`. No output roots appeared. | Working preview in the control. VIT-002 covers planning. No live capture follows from preview. |
| Quickstart to real input | A bounded loopback peer served the tracked `fss-packet/tests/fixtures/avc/baseline.264` sequence. DESCRIBE, SETUP and PLAY succeeded. Both ordinary manifest variants passed `site validate`. Omitting dimensions terminated the daemon with `ERR-MODEL-POOL-INPUT-001` both with and without the pinned model. | RC-39. Separate a missing size from an explicit mismatch. Admission must report the unresolved property before representing the site as ready. |
| Matched dimensions | Specifying 160×128 changes the manifest branch at `quickstart_cmd.rs:1594–1608` from sources to cameras. The default identity changes from `source:front-door` to `sensor:front-door`. Live IPC reported 17 ingested frames at the post-close sample without a model and at least three with it. Both 160-tick runs drained to zero active tasks and leaked obligations. | Ingestion is established for this fixture. Size, representation and identity changed together. Repeat with a fixed declared camera ID before attributing cause to any one difference. Counts are snapshots under load. Neither run established real event quality. |
| Readiness | On a fresh v2 root, three doctor calls reported healthy and three offline `fss status` calls exited 4 with `ERR-DOCTOR-NOT-A-DEPLOYMENT-001`. Query and orient opened the same site. This recurred after daemon shutdown. | RC-38. `deployment_status.rs:545` uses `DeploymentLayout::parse_canonical_text`. That parser rejects unknown keys including v2 projections at `reference_deployment/layout.rs:450`. Live IPC status is a distinct command. |
| Session economics | A one-token cumulative session request succeeded with a 300-token requested view and 296 context tokens in a separate fresh-mission trial. Subsequent bound orient at one refused with `ERR-AGENT-CONTEXT-INCOMPLETE-001`, and at 300 returned `ERR-AGENT-SESSION-STALE-001`. | RC-32/T25. Compare `deployment_session.rs:1601` with `deployment_session/orient.rs:151–157`. Specify and test how the opening response counts against the session ledger, independent of the view ceiling. |
| Probe disclosure | `site_probe/plan.rs:435` serializes the path the private `schemas/site_probe_plan.v1.json:565–580` requires. The VIT-003 test checks both streams for that path before checking approval. | RC-45. This is a private-preview schema versus test conflict. It establishes no credential-content exposure. Keep denial and public-output checks independent of the private contract. |
| Calibration and follow | A multi-zone rollup could discard pose generations before context selection. Every distinct sensor, currency, pose basis and state now survives as mandatory context or causes a typed refusal. A metadata-only read can detect a populated spool with no publication root. Other cases still require explicit custody inspection. | RC-44. Run `scripts/e2e/rc_t37_contract.sh` against the chosen tree. Compare adopted and withdrawn cameras, priced coverage detail, missing children, denied acknowledgments and exact redelivery. The eight pack budgets are exercised with a single sealed Brief basis. Each operation retains its own view authority. |
| MCP | FSS-179's redaction case stops on an input refusal, `ERR-MCP-ESCAPE-SHELL-001`. That prevents the intended downstream assertion. | RC-45. Keep that refusal, and use an admissible synthetic value to reach the redaction check. |
| Model identity | `model_ir_contract.rs:438` expects five frozen Model IR identities. The extra row at `registries/DIGEST_DOMAINS.md:1631` agrees with `scratch_planner.rs:30`. | RC-40. Preserve the scratch arena digest and previous IDs. Test exact scope and duplicate rejection before updating the frozen set. |
| Alert eligibility | Three alert campaign failures share `slo_alert_001.rs:1549`. The campaign expects an old InvalidSpec string while production returns AlertNotEligible and the registry names `ERR-ALERT-NOT-ELIGIBLE-001`. | RC-30/T23. The refusal itself is appropriate. Verify the current typed identity, zero attempts and the rest of the denominator after repairing the assertion. |

### What the service targets prove

The 25 dedicated qualification suites yielded **98 passes and six failures**. The unmodified archive ran the 18 suites outside `fss-reference`. Seven used the four-file control. Only the alert and agent handoff suites failed, three tests each. All 25 corresponding qualification tickets were already closed. The machine registry still marks all **28** active rows as targets and the old privacy ID as a tombstone.

Three targets have closed identity reconciliation tickets and **zero exact active issue mentions** in the pre-extension tracker. The cost registry names adjacent tests. Those tests can pass without observing the entire service requirement. The following were the missing dedicated proof assignments.

| Target and identity ticket | Existing partial proof | Required independent observation |
|---|---|---|
| SLO-MODEL-001, `fss-x4a.1.31.2` | `model_package_contract` stages and verifies an archive. Execution planning and activation have separate tests. | RC-41/T34. Bind acquisition, operator table, lowering, tensor identity, oracle tolerance, quality scope, repair and activation refusal to one generation. |
| SLO-RECOVERY-001, `fss-x4a.1.31.3` | `ledger_oracle_contract` compares replay to the ledger. | RC-42/T35. Price checkpoint publication and anchor-to-tip replay together. Measure actual replay tail and time to a verified serviceable read under the declared crash model. |
| SLO-RELEASE-001, `fss-x4a.1.31.4` | `replay_bundle_contract` checks replay. Native controls at `ql_native_lane.py:599–603` exclude full compilation and smoke. `offline_release_harness.py:596–603,640–645` writes rehearsal payloads. | RC-43/T36. Bind real native `release_qualify.sh:111` artifacts through the validated aggregate, independent download and final root. Preserve the rehearsal as a negative control. |

**Separate the clock from the workload model.** The query campaign assigns latency using counts and coefficients at `fss-core/src/slo_query_001.rs:1277` and stores elapsed microseconds separately. The live proxy sums declared stage times at `slo_live_001.rs:1095`. Alert, deletion, archive restore, initial answer, follow and orient also have deterministic timing paths. These provide repeatable test oracles. They cannot establish measured tail latency. The detect suite records elapsed time for its controlled workload. Its platform and workload still matter.

For an independent process-level sample, each of 21 consecutive invocations read the same local synthetic root. From process launch through stdout completion, median and nearest-rank p95 were 182.7/317.3 ms for orient, 180.1/229.9 ms for Pulse, and 208.7/297.9 ms for the events query. Within each command all 21 output digests agreed. These debug executables ran on a shared host. The 100 ms query target concerns a warm ledger and index. This sample includes startup and serialization and supports no pass or fail against that target.

### What ran and what remains blocked

| Source and scope | Passed | Failed | Decision |
|---|---:|---:|---|
| Locked unmodified archive, selected Rust targets | 977 | 1 | Model IR digest-set mismatch. The seven-binary build separately stops with E0425. |
| Four-file control, additional Rust targets | 510 | 13 | Alert 3, handoff 3, calibration 2, follow 1, MCP 1, probe 1, JPEG planning 1 and kernel selection 1. |
| Python service and governance tests | 211 | 0 | 91 service and 120 governance tests. Registry consistency does not prove the registered behaviors. |
| Official full and docs lanes on an archive | 0 | 2 | Both stopped at the same 60 manifest mismatches. No release credit. |

The two Rust rows cover 166 targets and 1,501 tests with none ignored. The 25 service suites, 500 twin cases and individual NS-4/5 CLI successes are **subsets**. The isolated kernel retry is separate. Full and docs used an unmodified archive on a filesystem that passed the same 10 GiB preflight. The shared checkout volume remained below the host's 14% free-space threshold. The archive has no Git metadata, so both receipts carry unknown commit and tree identities. The export command and base tree are recorded separately. Network sealing was degraded. The full lane passed policy, schema, SLO and architecture checks, then stopped before Rust, media and archive. Neither lane substitutes for controlled native DSR. The release listing again returned no entries. Installed deployments and owner exposure are unknown.

The evidence index covers 748 Markdown files and 176,247 lines at the follow-up anchor, including 2,418 indexed sections in the plan and contract selection. AGENTS, README and the comprehensive plan were read in full. The secondary pass used section indexing, explicit-ID joins and targeted reading. It does not certify line-by-line human review of all secondary material. The crosswalk includes 250 seeds, 116 invariants, 61 documentation tasks, 20 SSO and 24 numbered VIT assignments, 14 gates, 15 adapters, 36 algorithms, 14 agent operations, eight views, 41 cost rows, 29 SLO identities and 16 qualification lanes. Of the 250 seeds, 148 have literal IDs in Rust source and 162 in test paths. Eighty-two have neither. Thirty closed seeds lack a literal test-path hit. Names and semantic coverage differ. These are follow-up search priorities, not counts of missing implementations.

### Delivery order and verification

Scope is the existing parent `fss-rc-bridge-epic-tzu2o`. Append the suffixes below to locate each implementation and independent test ticket. A gate depends on the independent proof. Runner paths are planned deliverables. No ticket was closed during this assessment.

| Work and proof | Suffixes | First decisive observation | Downstream consumer |
|---|---|---|---|
| RC-38 / T31 | .56 / .57 | v2 offline root remains recognizable | T22 and GATE-110 |
| RC-39 / T32 | .58 / .59 | Fixed-ID, size-matched ingest and mismatch refusal | T22 and GATE-030 |
| RC-40 / T33 | .60 / .61 | Exact Model IR domain set survives mutation tests | RC-41 |
| RC-41 / T34 | .62 / .63 | Same package through qualification, cancellation and repair | T39 and GATE-050 |
| RC-42 / T35 | .64 / .65 | Bounded committed-tail recovery and usable read | T39 and GATE-040 |
| RC-43 / T36 | .66 / .67 | Partial or rehearsal release rejected | T39 and GOAL-017 |
| RC-44 / T37 | .68 / .69 | Pose and custody survive compact reads and rebase | T40 and GATE-110 |
| RC-45 / T38 | .70 / .71 | Private binding and separate reachable redaction proof | GATE-030 |
| RC-46 / T39 | .72 / .73 | Wrong measurement class or missing trial rejected | GOAL-010 |
| RC-47 / T40 | .74 / .75 | Forecast tested against a later independent observation | T41 and GOAL-004 |
| RC-48 / T41 | .76 / .77 | Cold verifier rejects a valid but unrelated root | GOAL-023 |
| RC-49 / T42 | .78 / .79 | Exact JPEG pin survives native selection and archive | GATE-030 |

**Start with RC-24/T17.** The viewer identifies 13 direct unlocks. RC-40, 42, 46, 47 and 48 are also ready for the independent contract work. Verify upstream availability before making a readiness claim. The new work adds 24 rows, 43 blocking links and 24 parent links. The live tracker moved from 734 to 758 open items. It also has 1,239 closed, 11 in progress and eight explicitly blocked. The viewer reports 187 actionable and 590 blocked by readiness. `br ready` returned 137. Use the actual ready queue when selecting work. The forecast covers 777 unfinished items and extrapolates historical throughput. It supplies no defensible delivery date for owner permission, held-out evidence or native hosts.

The proposed Git export has 744 open, 1,222 closed, 15 in progress and eight blocked, plus a tombstone. Twenty-seven earlier RC children and previously modified rows are local to the shared checkout. Dependencies introduced here all resolve in the exported tree. Seven existing closures still have active blocking prerequisites. Preserve their history and verify before relying on those closures.

**Review record.** The evidence comparison and exit checklist led to eight implementation and proof pairs. Three in-place revisions added four more pairs through the tracker. The tracker is available, so the skill's direct-resolution fallback for projects without a tracker does not apply. Five refinement passes covered ownership and source evidence, exact failure and budget cases, earlier commissioning/alert/session tests, gate dependencies, and who supplies each runner. The last issue mattered because a producer cannot wait for a blocked companion to supply its first test. Producers supply the initial runner. Companions extend and replay it independently. A final check found no missing pair, duplicated runner, dangling new link or dependency cycle across the 26 pairs from both reviews. These checks verify the plan. The planned repairs and independent runs are still open.

### Acceptance checklist and gap ownership

The source column identifies a line in §3 of the comprehensive plan at `e7940bd73`. Follow the stable occurrence resolution for 024/025 and NS-14/15. The corresponding implementation evidence and detailed repair sequence appear in the goal table below. The assessment is for the full claim. No whole goal was reducible to a stub or confidently classifiable as a regression from a qualified release. A red test alone does not establish either diagnosis.

Each GOAL has an owner under `fss-x4a.1.19.N`. **Coverage** asks whether the work open before this extension, if completed, explicitly requires the discriminator. “Yes” still needs execution. “Part” needs an additional assertion or integration. “No” identifies an unassigned proof. Sizes estimate the remaining verification effort. S is a single contract, M a cross-target fixture, L an integrated campaign, XL a field or native matrix. P0 blocks a trustworthy baseline or a safety claim, P1 blocks the associated capability, P2 increases breadth. These are planning estimates and confer no authority.

| GOAL / source | State | Gap · priority / size | Coverage | Owner and executable exit |
|---|---|---|---|---|
| 001 / 411 | PARTIAL | Integration P1/XL | Part | RC-08, 39. For each declared tuple open, ingest, reconnect, drift and revoke. Count a refused tuple separately from a stream. |
| 002 / 416 | PARTIAL | Contract P1/M | Part | RC-23, 39. Replay retained bytes across clock wrap, zero SSRC and corruption. Match source hashes and uncertainty at cold read. |
| 003 / 421 | UNPROVEN | Performance P1/L | Part | RC-20, 46. Measure full LAN glass-to-glass p95 ≤750 ms with admission, age and dropped samples accounted for. |
| 004 / 426 | PARTIAL | Integration P1/L | Part | RC-44, 47. Perturb a camera and revoke the old coverage witness in every view until a new certificate passes held-out residuals. |
| 005 / 431 | UNPROVEN | Field proof P1/XL | Part | RC-09, 41. Meet registered recall and false-alert confidence bounds per frozen release on held-out properties. Count abstentions. |
| 006 / 436 | PARTIAL | Implementation P0/M | Yes | RC-27. Freeze one feed and fail graph publication. No cell may support a negative read from the old epoch. |
| 007 / 441 | PARTIAL | Integration P1/M | Part | RC-29, 44. Reopen the same event in CLI and MCP. Match retained evidence, generation, shared causes and rejected explanations. |
| 008 / 447 | PARTIAL | Proof P0/L | No | RC-30, 42. Kill at each commit boundary. Match recovered authority to the committed prefix within the declared replay budget. |
| 009 / 452 | PARTIAL | Contract P0/L | Part | RC-12, 45. Separate private approval from public projection. Revoke mid-flight and verify all reachable copies or named blockers. |
| 010 / 457 | UNPROVEN | Performance P1/XL | Part | RC-20, 46. Reconcile all operations and camera-month overhead to one workload and its full deployment budget. |
| 011 / 462 | PARTIAL | Proof P1/L | Part | RC-10, 32. Pair bounded and full-context missions. Include failed tasks, human repair, hydration and marginal cost in the comparison. |
| 012 / 467 | PARTIAL | Proof P1/M | Yes | RC-07. Replay the minimal failing schedule through cancellation and drain twice. Require equal canonical digests and zero escaped work. |
| 013 / 472 | PARTIAL | Implementation P0/M | No | RC-24, 38. From a clean archive compare v1/v2 doctor, status and query, then invalidate a required child. No false healthy claim. |
| 014 / 476 | PARTIAL | Integration P1/L | Yes | RC-25–27. Stall each dependent service separately. Preserve ingestion, flag lost coverage, bound queue age and drain owners. |
| 015 / 481 | UNPROVEN | Field proof P1/XL | Yes | NS-13. Require validation on an untouched cohort, a signed decision and bit-stable pre-promotion replay. |
| 016 / 486 | PARTIAL | Contract P1/S | No | RC-40. Exercise admission of the scratch domain under a frozen owner set and reject a duplicate or foreign owner. Repeat architecture checks. |
| 017 / 491 | UNPROVEN | Release P0/XL | No | RC-43. Reject rehearsal inputs and partial native matrices. Retrieve and independently verify every child before accepting the root. |
| 018 / 496 | PARTIAL | Proof P2/L | Yes | WP-140. Reproduce paired baselines with split, seeds, censoring and failed trials intact on permitted inputs. |
| 019 / 501 | PARTIAL | Implementation P1/M | Part | RC-28, 38. Explain the source of effective values and reconcile status without disclosing secrets or silently repairing the site. |
| 020 / 507 | PARTIAL | Contract P1/M | Part | RC-32, 44. Enforce opening and cumulative budgets independently. Require a priced continuation or typed refusal with all critical warnings. |
| 021 / 513 | PARTIAL | Implementation P0/L | Yes | RC-37. Compare a witnessed feasible frontier to exhaustive small cases. Reject an unsafe plan even if a ranker puts it first. |
| 022 / 519 | PARTIAL | Integration P0/L | Part | RC-32, 42. Rehydrate on a different host. Expired grants, uncertain obligations and stale handles precede any retry. |
| 023 / 525 | UNPROVEN | Integration P0/L | Part | NS-12, RC-48. Race two principals. Exactly one valid writer, no transferred grant and the same final proof for both readers. |
| 024 / 531 | PARTIAL | Proof P1/M | Part | RC-44. Compare all eight views to the same authorized full projection and recover the cheapest permitted discriminating observation. |
| 025 / 538 | PARTIAL | Proof P1/L | Yes | NS-13. Inject contrary feedback and a reversal. Retain both episodes. No proposal changes live behavior without explicit promotion. |

#### Scenario acceptance against the same history

Each row adds an adversarial observation to the corresponding ticket under `fss-x4a.5.58.N`. Only 4 and 5 were closed. These are tests to perform, including when a narrower fixture is green. No field incident is asserted.

| NS / source | Best available boundary | What would falsify completion |
|---|---|---|
| 1 / 564 | Detector package and replay | A low-light occlusion becomes a confident negative, or one source supplies both votes. |
| 2 / 572 | Event eligibility reference | Benign continuity erases the event, stores permanent identity or hides a simultaneous unrelated anomaly. |
| 3 / 579 | Live disconnect, graph risk | Repeated frames still contribute coverage or blind intervals vanish across restart. |
| 4 / 585 | Closed tuple fixture | One firmware or crop change retains full support without requalification or loses the last source. |
| 5 / 591 | Closed calibration fixture, twin tests | Held-out manual capture disagrees with the published pose or the rejected fit has no residual explanation. |
| 6 / 598 | Local object publication | A child is reachable early, retry duplicates a root, or the recovered object cannot be read back. |
| 7 / 605 | Metadata read, hydration failures | A historical explanation loses its producer, or preparing an export also authorizes it. |
| 8 / 612 | Deletion campaign | A remote child, derived cache or memory remains accessible without a specific surviving obligation. |
| 9 / 618 | Fresh orient | The first bounded answer omits a contradiction, pending lease, pressure, frontier or basis. |
| 10 / 626 | Decision campaign | A third low-probability high-loss explanation disappears under a smaller budget. |
| 11 / 634 | Handoff campaign fails | A changed camera, policy or grant is silently reused after resume. |
| 12 / 642 | Workspace references | Claims transfer capability, duplicate an attempt or suppress a collaborator’s contrary finding. |
| 13 / 650 | Accretion campaign | Contrary outcomes disappear or feedback mutates policy before validation. |
| 14 / 659 | Restore failures | A fresh host repeats an uncertain send, publishes staged children early or forgets spent budget. |
| 15 / 668 | Frontier reference | The chosen probe is dominated after accounting for privacy, latency, compute and battery, or all clips are expanded for free. |

### Revision 1 · Isolate commissioning errors with a fixed camera

The first loopback comparison changed three variables. Six more runs pinned `--camera-id sensor:fixed`, the payload and the loopback protocol. Each used a fresh local root and ephemeral port. For the camera-shaped omission cases the harness removed only the dimensions field from the generated manifest before validation. All six validated and reached PLAY.

| Representation and declared size | Model | Outcome |
|---|---|---|
| Source, omitted | Off | Frame-size refusal after seven packets |
| Camera, omitted | Off and on | Both reached the same refusal |
| Camera, 192×128 | Off | Same refusal |
| Camera, 160×128 | Off and on | 36 packets each. IPC samples reported 16 and three ingested frames respectively. Both completed 160 ticks, zero active tasks and zero leaked obligations. |

The source conversion at `crates/fss-daemon/src/manifest.rs:908` and the camera omission handler at `manifest_parse.rs:295` supply the same 32×32 default defined in `manifest.rs:69`. The wrong-size control makes the error credible. Retain that check. RC-39 must distinguish a configured 32×32 stream from a missing declaration and require agreement before using any privacy coordinates. The fixed-ID results supersede the initial ambiguity. Neither a frame count nor a process exit certifies inference, event quality or retention.

RC-38 should test structurally valid, live, stopped, incomplete and foreign roots separately. The eleven passing `status_real_root` cases missed this commissioned v2 failure. RC-29 should use the same root through validation, IPC, shutdown and cold inspection. The proof must identify a missing stage, including a successful command that emitted no expected record.

**JPEG admission needs a separate contract check.** In the mixed-site preview, SSRC 0 and 1 both succeeded. Media index 15 succeeded and 16 failed at source 1. The first rejection expected at `site_cli_contract.rs:1109` conflicts with the native exact-zero semantics at `fss-reference/src/rtsp/jpeg_client.rs:75`. Compare `docs/SITE_PLANNING.md:48–51,224`. RC-49/T42 must follow a zero observation through preview, approval, native selection and archive receipt, and reject a substituted nonzero source. Preserve the independent 256/257 limit and whole-site refusal. Changing the test alone would leave an untested consumer.

The kernel-selection control failed twice at `package_detect_cli_contract.rs:46` with a cancellation during retained-source read. The isolated retry failed after 110.07 s. Earlier success on a different export does not explain cancellation here. RC-41/T34 must log which kernel invocation, deadline, cancellation source and stage fired. Establish separate evidence for equal output, distinct execution identities, and a cancelled run that produces no usable result.

### Revision 2 · Make the proof sensitive to the wrong result

**RC-46/T39, cross-check all 28 targets.** Bind each row to its measurement scope, cost units, Rust target, qualification entry, exact workload digest, platform tuple and evidence class. Separate deterministic proxy, instrumented process, authorized held-out site and controlled release host. Preserve the historical privacy tombstone. A checker must reject a proxy relabeled as a clock observation, a failed attempt deleted from the denominator, and a valid report for a different workload. A clean deterministic replay and a missed measured target can coexist.

* All 41 cost rows still require models. Twenty-two path and symbol pairs resolve. Nineteen references name drift records. The inverse `slo_ids` lookup has no row for query, continuity, quality, recall, false alert, quiescence, agent decision, robustness and resume. Reconcile forward references or explain each intentional asymmetry. An inverse lookup alone cannot prove missing accounting.
* Twenty-four of the 25 named Rust targets appear literally in lane scripts. Check whether generic workspace execution actually includes `slo_live_001_qualification_contract`. Require an execution receipt for each selected target and a typed reason for a skipped one. Absent direct spelling is a search result, not proof of omission.
* Measure from the registered event boundary through the last required acknowledgment. Preserve warm and cold runs separately. Use a monotonic clock for local elapsed time, clock intervals across devices and a distinct unknown when synchronization is inadequate. Publish counts, missed deadlines, drops, tails, peak bytes, CPU, traffic, storage, model cost, operator work and coverage under the same load. A crash cannot improve p95 by deleting a slow trial.
* Evaluate rare events on independent properties with the tuning split sealed before scoring. Pair each variant on identical authorized observations. Resample whole properties to preserve correlated devices and repeated days. Report conditional recall with observability, abstentions and blind time alongside false alerts per property-day. Keep the predeclared confidence rule. If no errors occur in exposure E, a homogeneous Poisson sensitivity check gives an upper one-sided 95% rate of about 2.996/E. This diagnostic cannot establish independence, replace the registered estimator or set a new gate. With no approved floor, exposure or adequate independent clusters, return insufficient evidence.
* Verify RC-41, 42 and 43 separately before aggregating them. Require a failure when a correct package uses the wrong platform, replay excludes a committed batch, or one native target is replaced with a rehearsal. An aggregate that cannot reject its own negative controls cannot advance readiness. Keep all 16 lane decisions, including unavailable lanes, with the root.

### Revision 3 · Test independent reconstruction and transfer

**RC-47/T40, property twin.** The 500 passing twin cases and closed FSS-096…099 establish useful pieces. The end of the chain needs its own held-out inputs. Coordinate with RC-T13 and the BTI owners. Use the independent labels only after prediction is frozen. A fit and its own generated trajectory cannot serve as independent truth.

| BTI units from the implementation crosswalk | Retain together | Deliberate counterexample |
|---|---|---|
| 001 import | Units, handedness, coordinate basis, neutral asset hash and transform | A reflected axis or rescaled mesh must not silently agree. |
| 002 atlas, 003 pose, 004 correspondence | Image provenance, withheld landmarks, uncertainty set, plausible camera matches and residuals | Repeat a texture or use coplanar points. Preserve multiple plausible poses or refuse a unique certificate. |
| 005 terrain, 006 trajectory, 007 next camera | Time intervals, reachable region and a prediction made before opening the next authorized observation | Remove a camera, change terrain or occlude a path. No visibility means unknown. The prediction cannot corroborate itself. |
| 008 invalidation, 009 independent qualification | Pose and policy epochs, queue and lost-work accounting, cold read, held-out property and review rights | Revoke the old epoch mid-flight and exchange labels between runs. Both the cached projection and the substituted proof must fail. |

Compare a simple exhaustive oracle on small scenes to the bounded online method. Retain all admissible high-loss alternatives before pruning. Test that a rigid change of the world coordinate basis preserves projected support within the declared tolerance. If either camera or clock is shared, count that failure domain once. Record residual quantiles, coverage of forecast regions, wrong-camera rate, abstentions, time and memory. An unapproved recording stays unavailable.

**RC-48/T41, independent reader.** FSS-199 owns one-version media replay. FSS-240 owns the mission rehearsal. Join their receipts by immutable source and generation, authorized projections and ordered batch ancestry. Let each NS scenario keep its own independent fixture and branch from a named common prefix where appropriate. Never merge incompatible timelines. A separate cold verifier needs only the published root, registered schemas, granted handles and its own budget. Swap two individually valid roots, omit a contradiction, substitute a generation and expire a lease one at a time. Each must break the correct link. Rebuilding from conversation, private producer state or a pre-populated cache is a failure.

1. Use VIT-001…004 for plan and authorization provenance. Distinguish the recorder, retention, clock, rights, masking, query and retrieval obligations under VIT-005…012 and 019…023. VIT-013…016 and 024…026 still own field, transport, provisioning and lifecycle evidence. Resolve decision references against the actual tracker before use. There are no primary VIT-017/018 titles in this snapshot. Never infer approval from numbering.
2. Check SSO-01…11 at the masked input and returned disposition edges. For 12…17 verify erasure, spatial projection, scoped watch, independent outcome observation, bounded probe and replay. Keep 18…20 as separate learning, recurrent-state and qualification proofs. A cognition receipt carries no execution authority.
3. Compare AOP-001…004 across fresh open, resume, orient and follow. Exercise 005…011 through investigation, preparation, grant loss, cancellation and explanation. Verify 012…014 by cold handoff, advisory feedback and read-only diagnosis. Compare Pulse, Brief, Case, Forensic, Operation, Handoff, Decision Diff and Epistemic Map against the same permitted state. Require explicit refusal where a surface is unavailable.
4. Preserve each scenario’s published, rejected, stale, redacted, indeterminate or unavailable state with a reason and next permitted action. No aggregate pass can mask a missing scenario. A full release requires additional native and distribution evidence under RC-43.

---

## First review of bfe9e2ee6 on December 12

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
- **Site.** The original commissioning path initialized storage before publishing the manifest. RC-29 now stages an exact intent, verifies or imports scoped vault entries and publishes service files and the manifest before storage publishes `LAYOUT`. A repeat may resume matching work before storage opens. An ambiguous partial root requires recovery. The existing v2 layout and evidence formats are unchanged.

  Run `scripts/e2e/rc_t22_contract.sh HEAD` on the owning source. The local commissioning check kills a child at eight publication boundaries and verifies offline inventory after recovery. On a single loopback site it checks the disconnected state first, then admits AVC with a pinned detector and checks the same root after drain. Follow and handoff preserve the historical transport gap. Snapshot replay now retains one latest native sample per sensor and zone, using the existing read budget and an ordered map. It cannot certify absence. The permit and lost-acknowledgment tests use their own fixtures.

  The positive RC-T22 arm takes the repository silhouette through the same loopback address, fixed model package and standing rule on one new site. It requires an admitted frame, a model-backed witness, an authenticated local delivery, an operator grant over the exact request, a restart without another attempt and a verified terminal receipt. The event is a witnessed single-camera alert. A canonical corroborated event remains absent. The independent standing journal has its own digest and unresolved count. A verified receipt on this lab route does not qualify production notification delivery or a release.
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
| RC-32/T25, budgets and proof | The original 800 and 20,000 grants both admit Pulse under its 300-token view ceiling. Opening also admitted 271 tokens on a grant of one in a synthetic empty deployment. Its mandatory set cost 201. | Run `scripts/e2e/rc_t25_contract.sh` on the chosen tree. This checks independent ceilings, cold debit recovery, exact lease loss, protected alternatives, mandatory overflow, two handoff campaigns and all 14 MCP operations. The local proof measures context and wire cost separately. Native qualification remains with `scripts/qualify.sh`. |
| RC-33/T26, pressure and shutdown | The initial unbounded motion trial pinned 12,805,694 bytes against 4,194,304. A second defect let new holds wait for maintenance before blocking admission. Live hold changes now refresh the same protected inventory used on reopen. This costs a pass over candidates and catalog references under the existing publication fence. | Run `scripts/e2e/rc_t26_contract.sh` locally. It checks 80 held keyframes at two loads with four MCP readers and eight simulated cameras, the original bounded scenario 3, and cancellation with unfinished publication, lease expiry and a delivery still indeterminate. The cap remains 4 MiB. Only an authorized release changes a hold. A refused drain issues no clean receipt and cannot promise custody of buffered frames. |
| RC-34/T27, RC-35/T28 and RC-36/T29, ingestion, replay and private receipt paths | AVI rejects a JPEG interpretation, recorded optical health/watch miss cancellation, and the long soak expects independent corroboration. One ONVIF test fails at umask 002 but passes at 022 and 077 using the same binary. | Reconcile exact codec metadata, cancellation order and the failure-domain witness. Set private modes explicitly on positive fixtures. Keep group-writable and swapped-parent refusal tests independent. |
| RC-37/T30, plan witnesses | Six plan-graph tests stop before their intended assertions at EvidenceRequired. | Provide a valid witnessed fixture and an unstamped twin. Exercise dominators, cycles and mutation rejection separately. |

**RC-35 replay.** At tick 110 two synthetic cameras originally emitted identical source bytes. The shared-source hold was correct. Run `scripts/e2e/rc_t28_contract.sh HEAD` for the duplicate control and the distinct-view replay. Set `FSS_RC_SOAK_OUT` to a fresh absolute directory to retain per-tick records and ordered ledger digests. The positive case uses eight-frame groups with 1 KiB padding for 540 ticks. The original four-frame groups with 2 KiB padding exhaust the same 256 KiB ring under two legal holds. Once all remaining records are protected, their minimum size includes one header and trailer per live object. The daemon then suspends perception and reports unavailable coverage. The overload test checks refusal and cold custody and excludes the unobserved tail from event counts. Both trials use lab hints, a common simulation clock and a shared activity model. They test distinct sources and declared failure domains, without establishing real detector independence or field accuracy.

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
