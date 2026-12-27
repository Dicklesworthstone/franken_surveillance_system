# Implementation status

**December 23, 2026 • `reference_implementation_unqualified` • 0 qualified claims.**
The [installation and replay review](docs/REALITY_CHECK_BRIDGE_PLAN.md) uses
`4d1162089` as the source baseline. Local CLI and stdio MCP paths, recorded review,
backup of a fresh V2 quickstart and bounded daemon operation have executable evidence.
[Backup after daemon startup](docs/REALITY_CHECK_BRIDGE_PLAN.md#what-changes-after-the-first-daemon-run)
refused even a disconnected, cleanly stopped site. The next milestone is
one incident that another operator can independently recover, explain and reconcile.
Each dated entry below applies only to its stated inputs. Release authority remains
`scripts/qualify.sh` with retained DSR receipts for all required targets.

### Checking a 14-operation MCP run

Run `cargo test --locked --offline -p fss-cli --test mcp_14_ops_adversarial_e2e -- --show-output`.
Use the `MCP scenario evidence` directory printed by that invocation under
`target/test-logs/mcp-14-ops/run-*/`. The v2 reporter publishes each
`step-N` directory with the report and JSONL transcript together. Require all
five steps, matching `runId` and `step`, one new case per step and an unchanged
outcome for every prior case. Check the exact byte length, SHA-256 and entry count
of each transcript against its report. Verify the five outcomes against Cargo,
including the two reader controls. Require success from Cargo, three populated
scenario reports and a final `PASS`. A filtered test can exit zero with
`INCOMPLETE`. Missing evidence or a publication failure cannot count as success.

The earlier v1 file at the fixed path could claim `PASS` after just the
privacy case produced a transcript. Five debug workspace runs through
`bb3a258be` failed both latency assertions while retaining such a file.
Keep those failures and the 10 ms warm and 15 ms concurrent budgets visible.

## Reading the status reports

| Surface | Reviewed status | Qualified count | Scope |
|---|---|---:|---|
| `fss capabilities --json` | `reference_implementation_unqualified` | `0` | The 78 implemented entries include library and fixture code. Three entries are partial, including live twin handoff. Five are unavailable. Use `fss capabilities --json --evidence ID` to locate the producer and test for an exact ID. Check installed dispatch and proof for the requested mode. |
| `website/public/capabilities.json` | `reference_implementation_unqualified` | `0` | The captured report matches an unbound diagnostic build. Inspect build provenance separately. Replaying the night digest changes coverage receipts and the Pulse outcome. |
| `architecture/claims.json` & `scripts/claim_proof_bundle_checker.py` | `0 / 29` promoted claims | `0` | No claim may promote without a verified on-disk proof bundle & passing `HEAD` receipt |
| `architecture/release_qualification.json` | `unqualified` | `0` | Multi-target DSR release matrix (`linux-x86_64`, `darwin-arm64`, `windows-x86_64`) and physical hardware-tuple field qualification remain open |

The [dashboard](docs/dashboard.md#check-a-pending-delivery) reports the journal
scope beside open deliveries. A missing standing journal cannot establish a zero
total. A partial journal invalidates a live frame. On one stopped synthetic site,
the browser observed a pending acceptance and subsequent verification at the same
ledger head. This local exercise does not establish end-to-end delivery on a real
site or recovery of an outbox after a storage failure.

The reviewed daemon rejects UVC and Tuya manifest kinds. The installed MCP program
uses local stdio. Supervised incremental search, a live second verifier and predictive
twin handoff need evidence from the running programs. The compact reader and producer
also need a bounded response when a site has many coverage gaps. The
[roadmap](ROADMAP.md) identifies the implementation and independent proof work.

Historical chronological engineering notes follow in reverse chronological order.


## Fallback preparation binds the exact original notification — 2026-12-06

Generic notification escalation now requires the original primary-route digest and
recomputes the complete stored request binding before preparing a child. Operation,
idempotency, effect class, policy primary channel, event references, optional metadata
and visual receipt must match the parent. Present visual attachments are verified
against their receipt before any journal write. Parents with explicit principal,
capability or lease-fence authority refuse because this legacy preparation path
cannot preserve that authority.

The public `prepare_escalation` signature adds `primary_route_digest` immediately after
`parent_payload`; all five existing repository call sites are updated. Three new
regressions cover 15 payload substitutions, route/policy/class/authority mismatches,
valid child inheritance, unchanged journals on refusal, and exact child retry after
durable reopen. Pinned formatting, whitespace checks and independent source/API
review passed. These regressions remain unexecuted under the full-Cargo environment
limitation below. This does not add an automatic live delivery worker.

## HTTPS notifications complete bounded informational and chunked responses — 2026-12-06

The shared HTTPS response reader now uses the existing strict HTTP head grammar,
separates informational replies from final receipt headers, and completes declared
or chunked bodies before acceptance. Conflicting lengths, malformed status/headers,
truncated chunks, invalid extensions, framing trailers and aggregate-budget exhaustion
remain indeterminate. Headers, body, chunk framing and trailers share one response
allowance. Unframed responses retain the documented head-only acceptance contract;
trailers cannot replace final receipt metadata, and acceptance still does not prove
delivery or acknowledgement.

**Verification boundary:** all 12 new parser tests passed in an isolated harness with
the pinned Rust compiler. It used the exact shared parsing functions and production
decoder/tests, with only `NotifyError` stubbed. Pinned formatting, whitespace checks
and independent source/API review passed. This is pure parser compilation and behavior
validation, not Cargo linkage, full-crate or TLS integration validation. The full
native test limitation below still applies.

## New native alerts retain eligibility after v1 migration — 2026-12-06

Native notification preview and commit now resolve the exact admitted legacy prefix
through the existing verified migration and reference-deletion owners. Original event
revisions contribute complete lineage and tamper invalidators; original raw privacy
policies retain their content identities and current-generation checks. New native
events still need their real source closure, event-owned retention pins, calibrated
decision and current privacy derivatives. Historical compatibility does not authorize
legacy events or relax route approval, effect custody, deletion or restore fences.

The original canonical migration receipt is checked before and after authority
reconstruction, including commit-time revalidation. Missing or changed receipts,
incomplete-migration sentinels, corrupt original policy bytes and canonical tamper
reports refuse before the effect closure is entered.

**Verification boundary:** five real-migration integration regressions cover successful
warm/cold reconstruction, refusal of legacy targets, receipt/sentinel custody,
original-policy corruption, valid-checksum pack-kind substitution and cross-event
tamper. Pinned Rust formatting and
independent source/API review completed. These daemon regressions have not executed:
the shared host exhausted its disk while compiling an unchanged dependency and
subsequent host restarts removed build caches. No changed-code Cargo check or runtime
qualification is claimed.

## Transmitted notification refusals preserve unresolved delivery — 2026-12-06

The shared HTTPS notification transport now treats HTTP rejection responses and
post-write TLS errors as indeterminate. It also rechecks cancellation/deadline after
the final response read. Durable delivery obligations therefore remain unresolved;
reopening cannot authorize a resend or a failed-only fallback from an uncertain
transmission. Tests cover six HTTP 4xx statuses alongside disconnect, redirect and
timeout cases. See `docs/NOTIFICATION_TRANSPORT_OUTCOMES.md` for the exact contract
and unexecuted full-TLS regression boundary.

## Native recording and retained reads continue across v1 migration — 2026-12-03

Native startup and immutable readers now share a bounded `VerifiedMigrationBasis`.
It verifies the exact receipt-named v2 history, every Merkle state transition, and the
reconstructed original v1 state at deletion bases and the migration head. Original
deletion plans retain their original anchors; later native records retain their
current contracts. The receipt is a budgeted immutable dependency and is checked
again before a retained read completes. Its original v1 journal-root field remains
provenance; this witness does not rehash the entire flat v1 object map at every epoch.

The scoped projection adapter reads original legacy manifest/metadata bytes without
changing their content identities. It skips denied objects before reading, recognizes
retained event-revision envelopes, and requires complete original effect receipts.
Reference tombstones still need independent exact deletion proof. The daemon retains
the same witness through prospective deletion preparation and reads migrated mask
policies through their original, verified pack kind.

Native H2/H3 now replay the admitted historical prefix alongside later native events.
Legacy evidence holds no longer poison native event-pin discovery. Active migrated
privacy policies remain checked at initial admission and final mask revalidation.
Each object's first observed kind and length stay pinned across repeated reads, so a
valid-checksum pack-header substitution cannot replace original custody. A present
incomplete-migration sentinel or corrupt receipt refuses daemon startup. With a
missing receipt, ordinary acquisition can retain the existing degraded behavior,
while protected native reads and reference-deletion-governed publication refuse.

**Verification boundary:** seven migration-witness regressions, four projection-unit
regressions, one real migrated-projection contract, and three daemon migration
regressions are authored. The daemon fixture includes a real legacy hold, active
mask, completed deletion, offline v1 source, actual packaged-model execution, new
native H2/H3, warm/cold restart, and a real-pack kind substitution. Pinned Rust
formatting/parsing, whitespace checks and independent source/API review completed.
These Rust regressions have not executed. Both the initial single-job metadata check
and the final targeted daemon integration check were killed during unchanged
`asupersync` compilation, including with debug/incremental disabled and one compiler
frontend thread. Repeated shared-host restarts also removed build caches. No completed
changed-code typecheck or runtime qualification is claimed. The 2026-12-06 section
records the subsequent native outbound notification compatibility implementation;
its separate execution boundary still applies.

## Camera identities remain distinct across recording and recovery — 2026-12-03

Runtime sensor regions, network/synthetic streams, GOP roots, liveness records and
coverage objects now bind the complete source identity. Common short names retain
their existing spelling. Names that formerly collided through colon replacement,
reserved-prefix ambiguity or truncation use bounded SHA-256 components; coverage
binds the complete ordered sensor/zone pair. Existing GOP names remain readable
through exact metadata/source checks and canonical positive ordinals. Current
retention dependencies avoid another camera's historical alias.

**Verification boundary:** three focused identity regressions and a six-camera
startup/recording/disconnect/reopen regression are authored. Pinned formatting and
whitespace checks passed; execution is subject to the build limitation above.

## Forwarded requests recover from proven refusals without duplicate commits — 2026-12-01

The daemon now preserves live publication after an exact request is refused before
canonical append. Exact combiner admission, terminal queue refusal and sink preflight
retain a typed phase result; ambiguous ledger append, projection publication and
result-wait failures remain conservative. A refused prospective deletion no longer
invalidates the committed deletion owner or blocks unrelated live events.

Durable forwarding now records bounded immutable attempts. A unique, store-borrowing
claim can close its attempt only after a sealed no-append outcome. The rejection must
be written and synced before IPC advertises retryability. Missing original custody or
pinned quota can therefore be corrected and the identical key, request and batch bytes
retried, including after restart. An abandoned or uncertain attempt stays pending.

Every fresh attempt first checks canonical history for the exact original batch. A
batch already committed through another key returns its existing receipt without
another append. Completed retries retain exact history verification and monotonic
generation-cache recovery. Repeated attempts never rebase the original batch.

Original v1 reservation/completion bytes remain compatible. Attempts are bounded to
32 total, with strict identity, ordinal, lifecycle, checksum, permission and contiguous
prefix checks. Partial or corrupt records are preserved and block dispatch; exclusive
creation and both durability barriers are required for ownership. At exhaustion,
receipt observation remains possible without a 33rd attempt. See
[forwarded request recovery](docs/forwarded_request_recovery.md).

**Verification boundary:** seven phase-refusal regressions accompany
`3d63978a5fa7cef0f5b47adda4ea08b8fb631e99`; this change adds fourteen attempt-store,
five IPC and four real-storage retry regressions. They include missing-child repair
after graceful reopen, quota recovery, exact receipt reuse under another key, uncertain
pending outcomes, concurrent ownership, torn records and bounded exhaustion.
Independent source/API review, pinned Rust formatting/parsing and whitespace checks
completed. These Rust tests have not executed. A genuine native test build was killed
during `fss-core` dependency compilation; a later metadata-only check stopped at its
shared-memory floor during dependency checking. No completed typecheck or runtime
qualification is claimed. The typed handoff is
`docs/SESSION_HANDOFF_2026-12-01_DURABLE_FORWARDING_RETRY.json`.

## Migrated ordinary queries retain native deletion compatibility — 2026-12-01

Pack-backed ordinary query reconstruction now composes receipt-verified migrated v1
deletion bases with the canonical native FSPP tombstone classifier. A later native
tombstone no longer makes an otherwise valid migrated deletion transcript unreadable.
The bridge preserves exact migration-prefix commitments, deletion denial, unrelated
events and current hold/privacy decisions; malformed or unknown deletion records still
refuse authority.

The implementation and three real-migration regressions are committed in
`1b1e4854a632ba1029939f4d3e118fdec9048a94`. Source review and pinned formatting checks
completed; runtime execution remains pending. This closes ordinary-query compatibility.
At this checkpoint, migrated native H2/H3 and daemon startup still required a verified
legacy basis witness, legacy pack-custody translation and original manifest projection
adaptation together. The 2026-12-03 section records the subsequent implementation and
its separate verification boundary.


## Running daemon forwards complete reference deletion transactions — 2026-12-01

The live exact-batch writer now admits a complete reference deletion header,
canonical transition parts and completion through the existing combiner. A private
prospective owner uses the same bounded deletion verifier before submission. Its
projection adapter maps only transitions actually present in that exact candidate,
while original plan metadata, payloads, witnesses, children and canonical batch
identity remain verified. The queue retains a bounded immutable interpretation for
that submission; it does not retain a borrowed resolver or grant one to later writes.

The existing publication gate covers preparation, canonical append, projection and
installation of the new deletion owner. Only an exact successful receipt installs
prospective state; an uncertain append latches refusal pending reconciliation.
Malformed proposed deletion metadata is rejected before append without poisoning
committed authority or blocking unrelated live events. Historical malformed
deletions still survive aliases and startup as conservative denial.

Verified reference deletion control now remains admissible when storage quota is
pinned, including headers and completion. The exception requires canonical proof;
adding an unrelated write cannot inherit it. Native FSPP candidates retain their
ordinary exact submission semantics. A committed header immediately denies its
logical closure, so evidence staged before deletion cannot publish afterward.

**Verification boundary:** ten new reference-preparation and real-store combiner
regressions are committed in `362ae41634f0b4dd3ba97e5ffd7016b796f2e067`.
Daemon regressions cover live forwarding, quota admission, staged-evidence races,
malformed proposal refusal, historical recovery and exact resumption after a graceful
restart between transition parts. These Rust tests remain
unexecuted. Pinned formatting and whitespace review completed for the foundation
before the workspace became unavailable; integration source and API reviews are
recorded in `docs/SESSION_HANDOFF_2026-12-01_LIVE_DELETION_FORWARDING.json`.
No completed native typecheck, runtime or release qualification is claimed.
This work enables canonical mutation forwarding; it does not attest filesystem
erasure, remote-copy removal or hardware behavior. Migrated v1 basis compatibility
and broader fusion/field qualification remain open.

## Live explanations admit precise mixed deletion history — 2026-12-01

Verified reference deletion headers now deny their exact object closure at live-proof
staging and again under the event publication gate. Unrelated explanations remain
available before deletion completion and after restart. Historical aliases cannot
clear denial; malformed metadata, exhausted bounds and ambiguous append outcomes
retain a conservative refusal. The owner reuses the canonical deletion verifier,
retains only bounded candidate history, and never reads deleted source bytes.

Native FSPP tombstones and reference plan transitions now have an explicit mixed
history reader. It verifies exact payload identities and preserves native event/import
retractions. A shared projection adapter translates only verified reference transitions
with present, rehashed plan metadata. The native H2/H3 reader and daemon startup use
that adapter, so completed historical reference deletions can coexist with unrelated
live explanations. This replaces the blanket publication barrier described in the
older sections below. Complete live forwarding is implemented by the newer section
above. Migrated v1 basis compatibility remains open.

Two existing native incident-review compiler errors were also repaired from actual
hosted diagnostics: the review slot parser now receives a borrowed string, and the
error identity preserves the storage error's receiver-bound lifetime. The historical
corroboration identity test now pins its original JPEG work budget, preserving all
five golden identities and current production defaults.

**Verification boundary:** new reference-owner, mixed-index, daemon publication/restart
and native H2/H3 regressions are authored and independently reviewed. Pinned-nightly
formatting/syntax checks passed for selected new reference and CLI modules. The real locked
CLI check reached registry dependencies and `fss-core`, then was interrupted with exit
130 before Asupersync when available memory fell below the known compilation
requirement. Two earlier attempts were killed during dependency compilation, and the
host disconnected repeatedly. No completed native typecheck, new Rust test pass,
hardware or release qualification is claimed. Hosted results from older commits are
diagnostic evidence, not validation of these changed bytes. The exact next commands
and remaining authority limits are recorded in
`docs/SESSION_HANDOFF_2026-12-01_DELETION_ADMISSION.json`.

## Native H2 now explains retained live incidents through CLI and MCP — 2026-12-01

The native reader reconstructs the exact event-named live decision after restart:
original observations and match order, topology and matching mechanism, available
clock receipts, actual historical calibration count tables, the complete fusion
query, and replayed fusion clusters, reasons, margins and counterfactual decisions.
It verifies the full native event and FSPP declaration, then follows at most 64 exact
supersedes revisions to the producing event. Current operator disposition remains
separate from that original decision. Missing declared native proof refuses instead
of returning an empty legacy explanation.

Current native privacy, masked model/cascade lineage, logical/permanent deletion
and final immutable-owner custody checks cover the complete projection. A historical
policy declaration cannot be erased into a permissive no-policy reading. Source hashes
are identified as native frame references; the result creates no SensorCapsule,
global identity, raw-source custody, clock-sample replay, current calibration-activation
or effect claim.

The explicit `--native-event=yes` / MCP `native_event: true` H2 mode requires the
exact current event revision and complete authority/effect anchor, plus existing
operator/launcher H2 grants. This gives native roots a usable analytic path without
inventing a legacy session or H0 descriptor. Imports, sessions, descriptors and
continuations are refused in that mode; existing descriptor-bound routes remain.
The v2 payload and separate native receipt bind the full admitted proof, current
privacy/state, certified graph neighborhood and actual usage. Shared read limits,
the 256 KiB payload/envelope ceilings and complete-or-refuse behavior remain in force.
See `docs/NATIVE_LIVE_EXPLANATION.md` for commands and operational limits.

**Verification boundary:** 49 focused Rust regressions are authored across the two
live-explanation checkpoints: producer replay (11), shared privacy (6), daemon
storage (7), supervisor (2), native reader/history (11) and CLI/MCP integration (12).
They remain unexecuted. All 47 existing `fss-fusion` library tests passed on the pinned
toolchain, as did 24 native/legacy schema admission cases and seven schema keyword
tests. The restored host parsed the changed modules with the pinned formatter, and
the actual robot-document generator and freshness check passed in the integration
checkout. Independent producer, publication, custody, fixture and transport reviews
were completed; wrapped/final-read cancellation now preserves cancellation identity.

The full locked offline CLI check was retried after recovering all 177 exact registry
archives and checking their Cargo.lock hashes. The execution host then disconnected
during dependency compilation, before diagnostics from the changed native crates.
No completed native typecheck, new Rust regression pass, final-tree formatting pass,
hardware or release qualification is claimed. The checkpoint preserves backed-up
source blobs; ephemeral formatting-only changes were not retained. Four pre-existing
duplicate registry domain names and unrelated semantic-plane findings remain;
new domains/modules/boundaries are registered without weakening a gate. The mixed
reference-deletion-history publication barrier and broader fusion/field qualification
obligations remain explicit in the typed handoff.

## Live event publication now retains replayable decision inputs — 2026-12-01

New native live incidents carry an acyclic explanation reference before their event
revision is sealed. The retained metadata includes the actual two observations
(including a prior-epoch window match), topology, available clock receipts, original
match mechanism, historical score-calibration count tables, fusion query and complete
fusion outcome. Strict replay reconstructs the tables, validates geometry and common
causes, reruns fusion and its removal counterfactuals, and checks the producing event.
A declared calibration generation alone cannot authorize a calibrated explanation.

The daemon admits each complete epoch before writing, stages immutable metadata before
publishing events, and rechecks object kind/hash, permanent deletion, owner identity and
current privacy under the existing event publication gate. The shared allowance bounds
repeated proof work and final reads; early per-ingest, frame and epoch accumulators
also bound proof allocation before final admission; missing or failed proof publication invalidates
the live window. Generic event publication refuses new explanation-bearing live events
without the checked perception owner. Existing physical source retention policy is
unchanged: this checkpoint retains analytic metadata, not new raw-GOP holds.
A historical reference deletion record/completion (including a later object alias) or
reserved deletion batch is a conservative publication barrier until the daemon gains
explicit reference deletion-owner integration. Ordinary native FSPP retention, capture,
unmatched privacy metadata and plain event publication continue; this barrier never
treats unverified deletion authority as absence of deletion.

**Verification boundary:** 26 focused regressions are authored across pure proof replay
(11), shared privacy lineage (6), storage admission/faults (7) and actual supervisor
cross-epoch/failure behavior (2). They have not executed on these bytes. The execution
host became unavailable before formatting, native typechecking or tests could run.
Static source review and independent Git blob/tree/integrity checks do not constitute
native runtime qualification. Native H2 reader/CLI integration is a separate following
checkpoint; broad calibrated-fusion and hydration beads remain open.

## Native recordings now drive read-only camera localization — 2026-12-01

`fss-file localize-native` connects an exact daemon media import and zero-based frame
index to the existing twin/atlas camera localizer. The immutable native source owner
supplies original JPEG, AVC or HEVC luma, including the verified retained predictor
chain when needed. Current privacy masks exclude the full descriptor footprint and
propagate through explicit raw-lens rectification. Source, exposure, decoder, mask,
image interpretation, twin/atlas contents and complete candidate or abstention output
are bound in a sealed native receipt. Host receive time stays host-monotonic.

The operator command verifies pinned archives and exact site/source identity, runs
alongside the recorder without opening a mutable deployment, and enforces read,
decode, geometry, receipt/report and cooperative deadline limits. All computation
and callbacks precede final source/deletion/privacy revalidation. Both output paths
are preflighted as distinct absent external destinations before work, then exported
as private create-new files. A runtime write failure remains an ordinary partial
file failure, not a transactional two-file publication. The preview publishes no
source, adopts no calibration and certifies no coverage. See
`docs/NATIVE_TWIN_LOCALIZATION.md` for selection, raw-image options and commands.

**Verification boundary:** eight real daemon-storage/operator regressions are authored
for raw JPEG versus the actual decoder/solver, source and receipt determinism, owner-local
geometry handles, descriptor privacy support, changed policy/deleted cached source,
budgets/cancellation/wrong grids, live-writer CLI output, refused source and conflicting
output destinations. Four CLI parser/export tests are authored. The existing actual
reordered AVC/HEVC codec oracle now also compares original luma across whole/split
chunks and checks all three decode bounds and cancellation. All fourteen changed Rust
modules passed pinned syntax parsing; the focused new/edited modules were formatted,
whitespace checks passed, and independent API/custody/export reviews found no remaining
source blocker. Native typechecking and execution remain unestablished: the fresh-host
locked offline daemon check reached `fss-core` but was killed in unchanged Asupersync
0.5.0 after 122.455 seconds at 3,877,380 KiB peak child RSS, before daemon diagnostics.
There is no new native runtime, hardware, multi-target or release qualification claim.

## Native H3 reconstructs held video across chunk boundaries — 2026-12-01

Native H3 footage and event queries now reconstruct AVC/HEVC predicted frames from
verified predecessor publications. The requested frame keeps its original import,
local index, source digest and receive timestamp. Earlier frames are decoder inputs;
event output remains restricted to cited frames inside the current event interval.
Every event dependency must have its own exact active canonical daemon source hold.
Releasing a predecessor hold refuses event hydration even when its bytes survive.

One pinned canonical replay indexes exact current declarations and numeric native
publication order by sensor, stream, adapter kind/identity and generation. Deleted,
retargeted, superseded, malformed or ambiguous boundaries cannot be skipped to find
older surviving bytes. Every admitted predecessor passes the ordinary live catalog,
metadata, source, logical-frame deletion and privacy checks under the original read
owner. Final custody rehashes cover all dependencies. Masks still apply to luma and
shared chroma before RGB, crop, resize and JPEG encoding.

Reconstruction admits at most sixteen predecessor chunks and sixteen MiB of
additional whole-chunk reads, with length checked before payload I/O. The existing
sixty-four-access-unit, sixteen-MiB encoded-prefix and 128-MiPixel aggregate decode
limits span the entire chain. Gaps, codec/source changes, discontinuities, missing
configuration, skipped pictures and exhausted allowances refuse the complete result.
Display reordering is resolved by the actual codec decode index.

The v3 native H3 receipt binds an oldest-to-target chain of exact root descriptors,
publication generations, imports, metadata, commit sequences, consumed frame ranges,
logical digests and event hold proofs. The full dependency set appears in proof
pointers and output pricing. Existing independent-frame v1 and same-chunk v2 bytes
remain unchanged. CLI and MCP use the existing shared decoder and admission path.
See `docs/NATIVE_VISUAL_HYDRATION.md` for behavior and limits.

**Verification boundary:** twelve reference regressions are authored for real
reordered AVC/HEVC split-versus-whole pixels and work, exact source spans, reset
suffixes, global work ceilings, boundary corruption/gaps/cancellation, false resets,
canonical alias precedence, numeric ordering and unavailable source barriers.
Independent source/API review and pinned `nightly-2026-08-31` formatting/parsing pass.
The actual locked native test build and a lower-memory metadata-only production
check were both killed by signal 9 while compiling unchanged `fss-core`, before any
changed source was checked. These new regressions are unexecuted; there is no new
native compilation, runtime, hardware or release qualification claim. The earlier
141 focused passes below qualify their original bytes only.

Ten additional CLI integration regressions now exercise real AVC/HEVC recordings
split into independently committed 2+2+1-frame chunks, comparing exact reconstructed
RGB, JPEG output and decode work with one-chunk replay. They cover complete source
and hold provenance, full and odd-coordinate shared-chroma privacy masks, crop and
downscale, deleted/corrupt/retired/retargeted predecessors, final dependency rehash,
exhausted shared read and response budgets, actual daemon event holds outside the
event interval, released-hold refusal, and the unchanged MCP translator through the
real CLI parser and shared hydration executor. Launcher/capability and H1-cursor
refusals remain on that same path. The fixture publishes real native video adapter
identities so the ordinary daemon retention closure supplies its predecessor holds.
These bring the new regression count to twenty-two; all remain unexecuted under
the compilation boundary above.

## Native incidents have an explicit operator review path — 2026-12-01

`fss-daemon event-review show|preview|commit` now operates on the native daemon's
canonical event revisions. Operators can investigate, resolve or reject an incident
with an exact approval and retained, source-labelled rationale. The predecessor's
observations, models, probability, time, identity, lineage and tamper concerns remain
unchanged; the new statement is `operator_asserted` and cannot become corroboration.
The native provenance root and cognition successor publish atomically in one batch.
Terminal reviewed incidents can subsequently use the existing separately approved
`event-holds` release workflow. See `docs/NATIVE_EVENT_REVIEW.md` for commands.

Admission verifies complete bounded native lineage and every prior review, and binds
the approved statement to the canonical head, manifest, contract, principal, deployment
path, physical publication/effect owners and exact effect-journal prefix. Unresolved
effects block a new decision. Exact current retries return the original receipt without
appending and permit unrelated later append-only activity. Prefix ancestry rejects
same-inode journal rollback; missing/replaced custody, stale/conflicting approvals,
expired/cancelled authority and restore-fenced mutation refuse. Reviews do not send
alerts, change effects or release source holds. The offline CLI requires the recorder's
existing exclusive owners and therefore runs with the daemon stopped.

**Verification boundary:** six real-storage lifecycle/custody regressions, three CLI
input/scope tests and two durable-journal prefix tests are authored. Two independent
source audits and pinned formatting passed. The native compilation attempt and its
single-compiler-thread retry both received SIGKILL in unchanged Asupersync before these
sources. No new native daemon/reference typecheck or test execution is claimed, and
FSS-087/FSS-231, hardware and multi-target qualification remain open. Previously
retained native build receipts do not qualify this new feature.

## Recorder bursts preserve every source and retention loss — 2026-12-01

The native supervisor now publishes source gaps, health transitions and retention sheds
in source-observation order instead of replacing earlier losses with the last loss of a
poll burst. The queue remains bounded by the existing 128-poll camera budget. Source
gaps cover the conservative hull of both adjacent host capture envelopes, including
clock uncertainty; unrelated media PTS remains provenance rather than a host-time bound.
Actual arrival time is recorded separately so uncertainty cannot invent a later arrival.
Canonical loss receipts retain both source endpoints and continuity policy, and a frame
that is itself shed still records its transport discontinuity. Later health, shed or
disconnect observations prevent transient coverage recovery.

**Verification boundary:** three new native recorder regressions cover repeated gaps
through canonical rebuild, asymmetric clock uncertainty with inverted media PTS, and
interleaved source gaps and oversized-frame sheds. Independent source review, pinned
formatting and whitespace checks passed. The real native check, including the existing
readiness/health/supervisor targets, was killed in unchanged Asupersync before reaching
FSS sources, both with ordinary and single-threaded compiler settings. These new daemon
tests remain unexecuted; no native daemon check, hardware field proof or completed NS-3
bead is claimed.

## Calibration admission binds the geometry actually checked — 2026-12-01

The native monitor now retains an opaque binding to its exact frozen pose, complete
intrinsics, image domain, geometry revision, source identities and computed disposition.
Tracking and handoff admission refuse a changed camera or an edited/unbound report even
when its calibration identifier is unchanged. Passing support must span the image using
inliers themselves; peripheral outliers cannot turn clustered support into a pass.

New retained observations identify this stricter rule as monitor policy v2. Historical
v1 observations replay their original all-match-span rule and exact receipt bytes, keep
their original policy visible, and remain unbound audit evidence. Unknown retained
policies refuse before native decoding. The existing receipt/package wire layouts and
deterministic work accounting remain unchanged. See
`docs/RETAINED_CALIBRATION_MONITOR.md` for compatibility and admission boundaries.

**Verification boundary:** all 14 focused native calibration gate, monitor and frontier
handoff tests passed on `nightly-2026-08-31`. Pinned formatting and source review passed
for the retained compatibility changes; their two new cold-replay/policy-refusal tests
are authored but not yet executed. The broader twin suite did not complete under the
available storage limit. No full reference, hardware or release qualification, and no
completed FSS-091/FSS-097 bead, is claimed.


## Explicit bounded outbox delivery through the native effect owner — 2026-12-01

`fss-daemon alert outbox-preview|outbox-dispatch` now connects retained incident
review work to one explicitly approved HTTPS destination. A page examines at most
sixteen incidents in stable event-ID order, including withheld or already-attempted
members. Exact continuation requires the original outbox head and an existing cursor;
refused or completed entries are never replaced with unreviewed work.

The immutable approval binds deployment, principal, contract, canonical head, physical
effect owner, exact retained membership, every current native plan or explicit refusal,
and the complete route. Mutable journal progress and process-local recovery flags are
excluded so an identical interrupted page can resume. Each event retains its original
operation identity and obligation in the existing effect journal. Any previously
committed or terminal operation is skipped; a Prepared operation must still match its
complete original proof. Fresh native source, privacy and policy validation runs again
before each commitment. No second queue or batch journal is introduced.

The CLI scopes alert grants to selected events and adapter grants to one destination.
Canonical cancellation requests are refused before credential access, including an
interrupted request whose journal still reports Prepared/Pending. Other selected
candidates can proceed. Wrong approvals and pages with no ready entries avoid opening
the vault. A finite monotonic operator deadline bounds sequential work; per-candidate
refusals remain visible while shared custody loss, ambiguous appends, owner cancellation
or expiry stops the remainder. Earlier outcomes survive later refusal and cleanup errors.
Relay acceptance continues to be separate from delivery and acknowledgement. These are
offline operator commands; an always-on notification service and acknowledgement-aware
escalation remain open. See `docs/DAEMON_NATIVE_ALERTS.md` for route, approval, pagination
and recovery commands.

Real execution also corrected stale test premises: reconciliation scenarios publish a
canonical Rejected/Hold successor to invalidate eligibility, and the supervisor fixture
supplies two distinct source pixel fields so common-source fusion recognizes independent
evidence. The cancellation test now corrupts an actual retained source byte while proving
canonical event custody survives. Incoming decode-retention fixtures retain exact sensor
identity despite sanitized-name collisions and explicitly publish the final buffered IDR
before strict shutdown. Existing calibration manifest checks share the original private
preflight helper; production policy, independence and shutdown guards are unchanged.

**Verification boundary:** the actual pinned-nightly production library and binary
compile with the locked native dependency graph. All twenty-one new batch regressions
execute and pass: nine native batch-proof/custody tests, four retained-selection tests,
five real CLI execution tests, two argument tests and one scoped-authority test.
The native notification suite passes 105/105, including the ten incoming cancellation
cases, real loopback HTTPS, lost acknowledgements, duplicate/location custody,
source/privacy proof, canonical reconciliation and calibrated live inference into
retained outbox revisions. The alert CLI suite passes 19/19, the existing calibration
manifest regression 1/1, the calibrated-policy coverage matrix 6/6, and native codec
decode-retention regressions 10/10: 141 distinct focused native passes. The later passes
supersede earlier compilation blockers for these exact cancellation, calibrated-policy
and decode-retention bytes; the earlier sections retain their original attempt records.
CLI execution fixtures use missing signing secrets to stop before DNS/socket access.
Two additional live-IPC tests were attempted and blocked by `bind_unix_socket:
PermissionDenied / Operation not permitted`; they are explicitly excluded from the
105-test rerun and remain unverified in this environment. No stub dependency, alternate
runtime, dependency-graph change or external notification was used for these results.
Broader release and physical-camera qualification remain open.

## Native event holds and retention preserve codec predecessors — 2026-12-01

Event evidence holds now include verified AVC/HEVC predecessor chunks back to a
configured IDR boundary. Retention protects the source dependencies of surviving
chunks and buffered P/B frames, and rechecks them at the irreversible preparation
fence and interrupted-retirement recovery. Whole expired groups remain reclaimable.
Capacity-authorized selections can expand through an unheld dependent group; age-only
expiry never expands into younger footage. New native keyframes start fresh chunks
while existing frame/byte limits still apply. No retained storage format changes.

Verification uses exact sensor, stream, generation, codec and adapter identity,
metadata and source digests, sequences and bounded reset syntax. Sanitized-name
collisions and unrelated keyframes cannot discharge a surviving source dependency.
Missing, discontinuous, corrupt or over-budget chains refuse the affected operation.
Lazy scanning shares cumulative 256-chunk/256-MiB bounds within each proof stage.
See `docs/NATIVE_MEDIA_DECODE_RETENTION.md` for reclamation rules and stage limits.

**Verification boundary:** ten real-codec/retention regression functions are authored,
independently reviewed and pinned-format checked. Native execution and production
typechecking remain blocked by the unchanged Asupersync SIGKILL described below.
H3/query cross-chunk prediction assembly is not implemented by source preservation;
hardware, native runtime and release qualification remain open. No broad retention
or codec bead is closed on the basis of these unexecuted tests.

## Native unsent alerts can be cancelled with retained proof — 2026-12-01

`fss-daemon alert cancel-preview|cancel` now settles an unsent `Prepared` operation
and its pending obligation without a transport or vault grant. Approval binds the
complete original preparation and authority, cancelling principal, deployment and
contract identity, and both held physical storage owners. Current event eligibility
is not reused. The bounded canonical request publishes root-last before the existing
effect journal atomically records cancellation and the matching obligation proof.
An interrupted request remains visibly Prepared/Pending; exact restart retries verify
the original request and append no duplicate terminal transition. Committed or
possibly dispatched attempts require reconciliation. Restored authority, replaced or
relocated journal custody, conflicting requests and expired grants refuse mutation.

Canonical status verifies delivery, acknowledgement and cancellation together at one
complete retained cut. Human status exposes the retained cancellation request and
exact retry approval. See `docs/NATIVE_ALERT_CANCELLATION.md` for the operator flow.

**Verification boundary:** ten native cancellation fixture tests and three CLI
argument/scope regressions are authored; source/API and independent lifecycle reviews
and pinned `nightly-2026-08-31` rustfmt passed. Native test execution and the subsequent
production-only `cargo check -p fss-daemon --lib --bins --locked --offline` both stopped
when the host killed unchanged Asupersync compilation with SIGKILL, before new daemon
diagnostics. The attempts were serial, with debug information and incremental builds
disabled and `-Zthreads=1`. These new bytes are not natively typechecked, test-passed or
release-qualified by the earlier build section below. No broad alert bead is closed.

## Calibrated rejection respects effective coverage and fusion — 2026-12-01

The calibrated unknown-presence policy normalizes inherited structural rejection
after every fusion branch. Rejection requires admitted calibrated evidence, complete
effective coverage and an explicit fusion `Reject`; otherwise the event remains
Indeterminate with an explicit reason. Positive evidence, model receipts, likelihoods
and the uncalibrated unit interval are preserved. Corrected decisions use immutable
policy generation `fss.reference_calibrated_unknown_presence_policy.v2`; historical
v1 generations remain readable. See `docs/CALIBRATED_POLICY_COVERAGE.md`.

**Verification boundary:** six coverage/calibration/positive-evidence/deterministic-
replay regressions are authored, independently source/API-reviewed and pinned-format
checked. The native regression command stopped at the same unchanged Asupersync
SIGKILL; no executed-test or field-detection qualification is claimed.

## Native alert production build verified on the pinned toolchain — 2026-12-01

The first complete native daemon compilation exposed private reference-module imports
in alert authority, recovery discovery and supervisor notification capture, an owned
string passed to the reconciliation slot parser, and three missing budget-error mappings
in operator authority construction. These are corrected without changing the dependency
graph, effect identities, storage formats or notification policy.

**Verification boundary:** `cargo check -p fss-daemon --lib --bins --locked --offline
-j 1 --config profile.dev.debug=0` passes with the repository-pinned
`nightly-2026-08-31` toolchain, `CARGO_INCREMENTAL=0` and `RUSTFLAGS=-Zthreads=1`.
This verifies the actual production library and binary against the locked native
workspace, including Asupersync; it supersedes the earlier production compile blocker.
The separate test-enabled dependency compilation was killed in `fss-reference` before
daemon test diagnostics. No daemon test execution or broader release qualification is
claimed by this build repair. Prior feature sections retain their original boundaries.

## Native alerts retain delivery attestations and separate acknowledgement — 2026-12-01

`fss-daemon alert reconcile-preview|reconcile` now closes the native historical
delivery loop without sending another notification. Exact approval binds the original
prepared effect and observed receipt, operation, statement, evidence digest, principal,
deployment, contract, canonical head, and both held physical storage owners. Current
event eligibility is not reused: resolved/corrected incidents, changed health or privacy,
and unavailable source footage do not erase a historical delivery question.

Delivered and not-delivered assertions share one immutable canonical slot. The record
and its manifest are durable before the native authority root is appended, then the
existing effect journal advances to Verified/Failed and retains the same proof on its
terminal obligation. Committed crash recovery first records uncertainty bound to that
exact published assertion; accepted and already-indeterminate attempts also reconcile.
Interrupted publication or journal continuation resumes the original clock-free
approval, while conflicting statements, principals, owners and outcomes refuse.

Operator acknowledgement has a separate immutable slot and does not change the effect
state, establish delivery or discharge an obligation. Every assertion retains explicit
`operator_asserted` provenance; `provider_delivery_verified` remains false. Independent
provider/read-receipt verification is not implemented. Canonical status verifies both
slots against one complete retained cut and preserves the original relay observation.
Journal-only fallback explicitly reports unknown canonical facts and a nonzero exit;
generic terminal proof digests cannot substitute for native attestation custody.

The CLI grants reconciliation authority only for the requested operation, with no
transport or vault grants, and accepts a bounded owner-only statement file. Read-only
history can be inspected by another authorized principal or at another deployment path.
Mutation remains bound to the approved owners and contract and refuses restored
authority. See `docs/DAEMON_NATIVE_ALERTS.md` for exact commands and recovery semantics.

**Verification boundary:** seven new delivery/recovery regressions, eight canonical
publication regressions and four CLI input/scope regressions are authored, independently
source/API-reviewed and pinned-format checked; the existing real TLS loopback success
case now continues through canonical operator reconciliation and corrupted-observation
refusal. These daemon tests remain unexecuted. The strongest prior native daemon check
was killed in unchanged Asupersync before reaching daemon sources (serial build, debug
information disabled, one compiler thread); current memory is below that failed peak.
The three held-ledger-owner tests passed separately. No native daemon typecheck,
end-to-end qualification, provider delivery proof or completed FSS-085/FSS-086 bead is
claimed. Automatic outbox dispatch, escalation and hardware/multi-target qualification
remain open.

## Native dispatch refuses relocated or replaced custody — 2026-12-01

Native notification operation IDs keep their existing encoding, including the canonical
deployment path digest. Before native preparation, dispatch now durably records one
immutable custody binding inside the existing effect journal's hash chain, then
publishes its matching bounded location sidecar. The binding names the canonical path
and actual held physical journal pin. It creates no operation, effect receipt or
obligation. Moving or hard-linking the same journal between roots, including returning
to an old root with a stale sidecar, cannot create a second dispatch namespace. A
byte-identical copy cannot reuse the original physical pin.

Read-only admission runs before vault access. Durable binding runs inside fresh
canonical authority validation, with exact Prepared-intent checking and live grants
and attempt-budget checks before and after the custody write. Only empty or Prepared-only
native history may bootstrap missing custody. Non-Prepared legacy history without a
binding, orphan sidecars, missing postcommit sidecars, conflicts, corrupt records and
unsupported physical identity refuse. An interrupted metadata-only binding can finish
at its original location without inventing an effect. Status and reconciliation remain
independent of dispatch-location admission and retain their own proof requirements.

The distinct effect-journal record kind 5 has a fixed purpose and a 512-byte canonical
payload ceiling. All durable open, inspection and replay paths validate its one immutable
slot, preserve legacy receipts, and refuse duplicates, malformed records and later
version downgrade. Exact writer retries append nothing and still check current physical
ownership and the committed tail. Retained legacy webhook verification now validates the
whole typed history before skipping this metadata; unknown records cannot hide after an
earlier accepted observation. Older binaries refuse the new record kind, so this is not a
backward-readable journal-format upgrade. No automatic relocation or legacy migration
is provided; deleting history or custody files is not recovery.

Reconciliation also rechecks elapsed live authority after history reads, immediately
before canonical submission, and before journal continuation. The original monotonic
clock pair covers work since entry without changing approval bytes; expired exact
retries cannot publish or invoke the continuation.

**Verification boundary:** eleven native location regressions, eight durable custody
regressions and one retained-webhook compatibility regression, plus an elapsed-deadline publication
regression, are authored, independently
source/API-reviewed and pinned-format checked. They cover moved/hard-linked/copied
journals, stale and orphan sidecars, metadata-only crash recovery, ambiguous append
boundaries, exact retries, legacy receipt preservation, version barriers and unknown
records. These twenty-one regressions remain unexecuted because the actual reference/daemon
dependency closure includes unchanged Asupersync, whose compiler was killed before these
sources. No substitute runtime, sliced-source harness or native pass is claimed.

## Native reconciliation binds the held publication owner — 2026-12-01

The native epoch ledger now exposes a physical identity derived from its already-open
exclusive owner descriptor. The publication combiner returns that identity only while
the regular owner path still names the held file. Identical copied bytes, a replaced
or missing owner, and a symlink cannot substitute for that retained authority.
Unsupported physical identity refuses rather than manufacturing a portable pin.

This supplies the second storage-owner binding needed for exact native delivery
reconciliation approval, alongside the existing effect-journal pin. Canonical history
and current publication are still verified separately; a physical pin alone makes no
semantic-history claim.

**Verification boundary:** all three real native `native_owner_pin_contract` tests
passed on the pinned toolchain, covering unchanged reopen, replacement with identical
bytes, missing/symlinked owner refusal and the unsupported-platform contract. Source/API
review and pinned formatting passed. The combiner forwarding API is source-reviewed;
these component tests do not qualify the full daemon reconciliation path.

## Native events have an explicitly approved HTTPS delivery path — 2026-12-01

`fss-daemon alert preview|dispatch|status` now connects a current native v2 event to
one signed, pinned HTTPS webhook attempt. The offline preview exposes the exact
event, current canonical head, decision and contract basis, source/sensor references,
normalized destination, TLS SPKI pin, vault secret handle, timeout, operation and
obligation identities, and approval digest. Dispatch requires the exact approval
before credential access and recomputes the full native proof under the existing
publication/retention gate. Ordinary daemon regions gain no dispatch authority.

Admission requires an exact Corroborated/PrepareAlert decision, complete canonical
history and event lineage, domain-wide tamper checks, current and overlapping
historical health checks, actual retained native source frames with active event-owned
pins, and current source-bound model/cascade privacy derivatives. Restored authority,
missing/pruned proof, released source protection, privacy drift and stale heads refuse.
A clean recorder stop does not rewrite valid historical evidence as a health failure.

The existing fixed effect journal is exclusively opened with bounded replay, and
preparation/commitment are durable before dispatch. Its native-specific storage opener
cannot initialize a journal erased after preflight. Same-event/same-endpoint duplicate
identity survives route relabeling, equivalent URL spelling, key/pin/timeout rotation,
operator changes and approval refresh. Committed, accepted, uncertain and terminal
operations never automatically resend. Lost acknowledgements and post-write HTTP
rejections preserve uncertainty; outcome-journal failures remain explicit refusals.

Accepted requests retain a bounded canonical DNS/TLS/request/protocol observation
before AdapterAccepted publication. Status verifies that retained observation after
restart and remains usable after the source event becomes ineligible. Relay acceptance
leaves its obligation pending; this version refuses unsupported Observed/Verified
native states without a dedicated owner-attested reconciliation path. CLI results
preserve operation identities and retained outcomes across post-attempt cleanup errors.
The wire profile is references-v1 only. See `docs/DAEMON_NATIVE_ALERTS.md`.

**Verification boundary:** 25 real native ledger integration tests passed for the
complete-history and existing-only custody prerequisites. Eleven native authority,
nine native delivery (including three real storage/TLS loopback cases), and four CLI
parser/scope regressions are authored, independently source/API-reviewed and formatted,
but remain unexecuted. Three bounded daemon builds stopped in unchanged Asupersync
before reaching these sources: one timeout and two compiler SIGKILLs, including a
serial shipping-library attempt with debug information disabled. No daemon native
typecheck, end-to-end delivery pass, hardware or release qualification is claimed.

This implements the explicit offline operator slice of FSS-085/FSS-086. Automatic
outbox delivery, escalation and native independent delivery/human-ack reconciliation
remain open. DNS and internal TLS reads use cooperative deadline checks/socket waits;
a slow resolver or peer may hold the offline call beyond its nominal timeout, while
late successful transport is refused before application write. Existing physical
journal identity support is Unix-only and unsupported platforms refuse. No real
external notification was sent during this implementation.

## Existing effect custody cannot be silently initialized — 2026-12-01

A new existing-only exclusive journal opener verifies and replays the exact locked
regular file within an explicit byte ceiling. It refuses missing paths, symlinks,
physical identity changes, incomplete tails, competing owners and oversized history.
The returned recovery report comes from the writer's same descriptor, avoiding a
second unbounded read or a path replacement between verification and replay.
The durable effect layer exposes this opener for native dispatch without changing
ordinary deployment initialization.

**Verification boundary:** all three real native `existing_journal_contract` tests
passed on the pinned toolchain with test debug information disabled. They exercise
missing-file refusal without creation, exact size bounds, hard-link alias ownership,
append/reopen, and symlink/incomplete-tail refusal without modifying source bytes.
The durable effect wrapper passed source/API review; its broader dependency build
has not completed. All 22 `exact_head_receipt_contract` tests also passed, including
the complete canonical-history proof below. These component results do not qualify
the native daemon alert integration or the complete release matrix.

## Native alert admission can prove complete canonical history — 2026-12-01

The epoch ledger and publication combiner now expose a bounded genesis-to-current-head
proof. Native notification admission needs this complete history to account for older
tamper and health invalidators that a latest-object projection cannot establish.
The proof reuses the existing canonical receipt scanner, verifies genesis, every
contiguous batch, the owner's index and the exact materialized publication head,
and retains all returned batches within one cumulative epoch/record/byte allowance.

Pruned prefixes, unresolved appends, corrupt history, publication poison and exceeded
budgets refuse the whole proof. The selected-receipt limit remains unchanged; complete
history can cover more than 256 batches only within its explicit proof budget.
Three real-ledger regressions cover 257-batch traversal, exact and exhausted budgets,
reopen, a pruned prefix despite a valid checkpoint, and an indeterminate append.
The projection publication-poison regression also covers this API.

**Verification boundary:** all 22 real native `exact_head_receipt_contract` tests
passed on the pinned toolchain, including the three new complete-history regressions;
source/API review and pinned formatting also passed. The projection publication-poison
extension remains source-reviewed without native execution. This is the bounded
evidence prerequisite for native FSS-085/FSS-086 dispatch, and does not itself authorize
a notification or qualify the full alert delivery requirement.

## Terminal incident footage holds have an explicit native release path — 2026-11-30

`fss-daemon event-holds preview|release` now exposes complete, explicitly approved
release of the native recording pins owned by one Resolved or Rejected incident.
The storage API proves original pin provenance and current canonical generations,
binds approval to deployment/root/principal/event/head/closure, and atomically commits
only that incident's active releases. Stale approval, unresolved events, incomplete
proofs and scope/cancellation failures refuse. Fresh empty closures append no history.
Other incident/operator holds, repair obligations and catalog references remain intact.

The offline command defers existing footage retirements while opening storage, so
preview and release delete no source bytes. Ordinary retention maintenance remains
responsible for any later eligible reclamation. Canonical receipts survive projection
or postcommit cleanup failure, with explicit recovery-required output. Native pin
creation also refuses hold-ID collisions instead of overwriting unrelated protection.
See `docs/DAEMON_EVENT_HOLD_RELEASE.md` for commands and result semantics.

Real-storage and CLI regressions are authored and source/API review is complete.
Native execution remains unverified on the current host, which killed bounded core
compilation attempts and lost its Rust tool cache. Earlier component passes do not
qualify these new paths; no release or reclamation claim is inferred from source review.

## Damaged incidents no longer starve notification recovery — 2026-11-30

Bounded notification discovery now distinguishes a refused incident from a failed
shared authority/storage boundary. Missing or corrupt event metadata and unverifiable
lineage are recorded as per-head refusals; later healthy incidents still reach durable
review. Cancellation, authority loss, unknown errors, shared anchor drift and owner
failures continue to refuse the entire page. No unverified head becomes a candidate.

The supervisor advances its traversal only after healthy observations are durable,
retains its last completed watermark across every refused sweep, and retries failed
heads on a fresh sweep. The refusal stays visible until a complete clean traversal.
This removes starvation without losing failed incidents or overstating recovery.
Regression cases cover first-head damage, later independent incidents, repeated failed
sweeps, repair, withheld successors and cancellation. Source/API review completed;
native execution remains unverified after the current host killed two bounded core
compilation attempts and subsequently lost its tool cache. Earlier component passes
do not qualify these changed recovery paths.

## Session recovery after a paid read — 2026-12-18

At zero balance, preparing a handoff and resuming a valid earlier handoff
now report exhaustion. An explicit orientation limit above a positive
balance gets a different recovery instruction. The caller can lower or
omit that limit and let the next admission check what still fits. Neither
condition calls for a workspace rebase. The [session guide](docs/AGENT_FOLLOW_WAIT.md)
describes the two recovery classes and the remaining context limits.

## Interrupted H0 and H1 replies — 2026-12-18

A closed stdout pipe could make the unified CLI panic after spending
session tokens. The dispatcher now checks writes and flushes, preserves
existing refusals and reports an incomplete delivery on stderr when
possible. [Recovery guidance](docs/AGENT_EVENT_HYDRATION.md) covers partial
output, missing diagnostics and consumed cursors. A successful write
still leaves recipient acknowledgment unknown. The MCP launcher keeps
its existing closed-pipe behavior.

## Session checkpoint recovery — 2026-12-18

A complete earlier snapshot appended after an H0 charge let the old CLI
perform another read. The native writer and recovery path now check that
plain checkpoints preserve earlier session authority, spend, time, symbol
bindings and closed identities. A conflicting extension requires explicit
reconciliation even when the current pin names a valid earlier record.
The [recovery guide](docs/AGENT_EVENT_HYDRATION.md) describes the refusal
and the independent trust required for the root pin. A charge still cannot
prove the recipient received the reply.

## Session balances on open, orient and resume — 2026-12-18

The installed Linux CLI and MCP now report the verified journal balance in
`payload.resourceState.available.tokens` on full session views. The previous
reader reported 1,600 for a 37,000-token session on the after-hours recording.
Opening again after H0 showed 32,000. Resuming the original handoff after H1
showed 16,000. Both reconstruction passes still counted toward response work.
The original handoff retained its grant.

On three new sites, grants of 800, 1,600 and 10,000 survived orientation,
handoff and repeated cold resume without a debit. The [reader guide](docs/AGENT_FOLLOW_WAIT.md)
explains which value to use with each build. This local replay covers admission
snapshots. It establishes no reservation, settlement or delivery guarantee.
RC-84 remains open for independent accounting and competing readers.

With exactly 5,000 tokens, a successful H0 read left the next orientation
reporting a stale session on both transports. An authorized orientation
or exact open retry now reports an exhausted grant at zero. The operator
must obtain a new authorized allowance before further paid work.

## Retained event metadata and journal recovery — 2026-12-18

The 64-frame after-hours recording previously refused even H0. The installed
Linux debug CLI and MCP now deliver H0 and H1 in either order of transport.
The H1 synopsis used 39,865 of 65,536 bytes. An independent read of the
retained revision matched all 63 evidence and capsule pairs in order.
The [metadata contract](docs/AGENT_EVENT_HYDRATION.md) describes when the
builder shares repeated fields and how to check the remaining grant.

A grant of 21,000 paid for both levels. At 20,999 the second request refused
and the journal retained only the H0 charge. In a smaller fixture, two cold
handoffs preserved both debits. The previous and current readers returned
identical H0 and H1 artifacts from copies of the same small session.

Three integration suites passed 26 tests. A 240-frame synthetic fixture
still refused before charging. A torn journal, rollback or foreign pin now
returns the registered store error. An earlier pin on the same complete
journal preserved the charge and consumed cursor. These are local reference
results. [The handoff](docs/SESSION_HANDOFF_2026-12-17_INDEPENDENT_READER.json)
records the proof boundary and remaining RC-84 work.

## Offline reply checks and native cancellation — 2026-12-18

The installer checks two identical exports, each resource and URI binding, and
the complete reference, probe and hydration bases against their frozen binary
fixtures. The [standalone reader](scripts/verify_agent_reply.py) takes a trusted
export digest and checks full envelopes and present payloads without fetching
schemas. See [the offline instructions](README.md#verify-agent-replies-offline).

In a private Linux network namespace with the checkout hidden, the copied debug
readers exercised missing, empty and torn standing histories. The independent
reader and the in-tree validator agreed on 135 published examples and 18 fresh
envelopes across 14 operation IDs. Twenty envelopes carried no payload. These
counts include refusals. The original v2 cancellation preview in this run failed
on a missing v1 lock. A schema pass says nothing about successful revocation.

The cancellation path now selects existing writer files by canonical layout.
V1 uses `objects/LOCK`. On Unix, v2 also supports session cancellation by
holding the pack owner at `LOCK`, the epoch owner at `ledger/LOCK` and the
effect journal at `effects/journal.fssj` through admission and publication.
Missing, linked or occupied files stop the request. A preview cannot revoke
the session. Exact owner approval remains required and outstanding deliveries
stay in custody.

All eight cancellation integration tests passed on a Linux build worker.
The freshly installed debug tools reproduced the export and passed all 46
companion checks. The isolated replay rejected a stale approval, accepted the
exact approval through MCP and recovered the same receipt through a new CLI
process. Every file outside the synthetic site's agent state retained its
original bytes. Both validators agreed on the 135 published and 25 fresh
replies, including 140 present payloads covering all 14 operation IDs.

The policy rerun passed the manifest audit after seven existing inputs were
registered or refreshed. It stopped at release packaging after 44 successful
steps. The shared Git index names 57 absent files. Their same-named counterparts
under `fss-qual-sim` have different contents. The release check remains intact.

The [handoff](docs/SESSION_HANDOFF_2026-12-17_INDEPENDENT_READER.json) separates
the original observations from subsequent tests. RC-79 and RC-T72 still need
clean, pinned installation and independent qualification. No release claim changed.

## Live review of held incidents — 2026-12-18

The [live admission filters](docs/DAEMON_NOTIFICATION_OUTBOX.md#find-live-holds)
select the latest retained decisions across a pinned inventory. The CLI keeps
recovery uncertainty visible and withholds partial results on a failed read.
A private site with 256 fully queued incidents followed by a mixed enqueue
and rate hold returned that last incident with a one-row output limit.
The bounded collector also found a hold on page 16 of a 4,096-incident fixture.
The stopped history reader remains necessary for replaced decisions.

The [session handoff](docs/SESSION_HANDOFF_2026-12-17_INDEPENDENT_READER.json)
records the synthetic probes, supervisor tests, earlier failures and current
qualification limits. Severity and delivery remain unknown. RC-83 and its
independent proof RC-T76 remain open for protected escalation and provider
reconciliation under revocation, restart and resource pressure.

### Standing dispatch and the live dashboard

The [live dispatch warnings](docs/DAEMON_NOTIFICATION_OUTBOX.md#live-dispatch-warnings)
distinguish refused work, endpoint acceptance and uncertain effects.
Status readers can see bounded retry decisions, including queue pressure.
A deferred retry keeps its slot. The dashboard preserves the cluster
count when the matching decision carries an admission summary. It asks
for a fresh snapshot if a one-shot subscription loses its continuation.

The synthetic dashboard exercise covers a shared-domain hold, three
sensor warnings at one commit, a corroborated incident and a vault refusal
with no send attempt. A separate TLS loopback exercise verified two
signed requests, dropped the second reply and saw no third request on
journal reopen or rule revocation. These checks do not establish recipient
delivery, a full recorder restart or independent qualification.

## Live notification review reaches the complete retained backlog — 2026-11-30

`fss-daemon notification-outbox --live` now queries the running daemon through its
existing owner-authenticated, capability-scoped local IPC service. Operators can
traverse all retained incidents in pages of 1–256 entries while recording and exclusive
journal custody continue. Responses preserve first/latest event references, original
commit roots, global review counts, canonical recovery progress and explicit absence
of dispatch authority. Every continuation requires the exact prior journal head and
event-ID cursor; changed heads require a fresh first page. Offline inspection remains
explicitly separate, and live failures never silently reopen physical custody.

The owner shares immutable bounded snapshots, reuses unchanged indices and copies
only the requested page. Poisoned or quarantined custody replaces any healthy cached
page with a refusal, including when a later tick step fails. Snapshot publication binds
the actual storage root independently of an optional IPC socket root override. Strict
wire and client validation reject inconsistent counts, scope, ordering and response IDs.
Existing wire tags retain their bytes; unsupported handlers default to refusal.

**Verification boundary:** pinned native component builds pass 13 real outbox tests,
eight new canonical notification wire tests, seven existing wire compatibility tests,
and two exact production page-selection tests over real disk-backed custody, including
257-incident traversal. Seven live-view regressions, client response tests and CLI
tests are authored. The final root-binding field and parser/renderer additions postdate
the native runs; a host interruption removed the native tool cache before their final
rerun. Five client, four parser and one renderer test remain unexecuted. The actual
asynchronous socket/supervisor integration tests and
full daemon type check remain unexecuted after the earlier unchanged Asupersync compiler
SIGKILL. Component passes do not supply daemon or release qualification. This extends
the FSS-085/FSS-086 review path without granting route approval or automatic delivery.
See [durable notification review](docs/DAEMON_NOTIFICATION_OUTBOX.md).

## Notification custody failures preserve camera recording — 2026-11-30

Notification-outbox open/create failures now quarantine review work while the daemon
continues starting cameras and retaining source recordings. The original custody error
remains available to inspection and recovery. No failed owner is recreated or reopened
during that process, including after an operator repairs files or releases a competing
lock. A cold restart can recover the repaired backlog. Status distinguishes ready,
poisoned and quarantined custody, and unavailable counts are null rather than zero.

Four filesystem/synthetic-camera integration regressions cover corrupt bootstrap,
missing journal or pins, competing ownership and invalid initial paths, including
continued frame/GOP retention and recovery only after restart. Pinned formatting and
independent source/API review passed; these supervisor tests remain unexecuted. The
original 11 durable-outbox tests now pass in a native component build using actual
core, journal, spool and file-custody sources. Full daemon compilation still lacks a
passing result after the earlier unchanged Asupersync compiler SIGKILL. This section
supersedes the earlier startup-refusal limitation; it grants no delivery authority.

## Committed incidents reach a durable notification review backlog — 2026-11-30

The daemon retains notification review references only after successful canonical
event publication, with the exact event revision, decision, original commit roots
and stable incident identity. Later policy-withheld and terminal revisions update
the same entry; exact publication/recovery retries append nothing. The bounded
journal and independent local pin custody refuse conflicts, corrupt/missing history,
scope changes and ambiguous writes. No retained entry grants delivery authority.

Startup and normal ticks recover missed handoffs through one current event head per
step. Unknown or changed heads use the existing complete canonical admission; exact
already-retained references skip repeat proof work without claiming fresh validity.
Recovery captures its watermark at the start of each event-ID sweep, preventing a
mid-sweep update behind the cursor from being lost. Refusals preserve recovery
progress and appear in tick/daemon telemetry without reordering canonical deltas.
Runtime notification failures leave successful publication and source capture intact;
invalid preexisting outbox custody still refuses startup before camera connection.

The offline `fss-daemon notification-outbox` command exposes retained first/latest
references, review-required counts and explicit absence of dispatch authority.
Recovery covers current heads, not every historical eligible revision. Fixed capacity
and unverifiable heads can block further recovery and remain visible. Automatic
notification dispatch, route approval, provider reconciliation and acknowledgements
remain separate work. See [durable notification review](docs/DAEMON_NOTIFICATION_OUTBOX.md).
This advances `fss-x4a.16.5` and `fss-x4a.16.6` without closing their broader requirements.

**Verification boundary:** 27 focused outbox, canonical-discovery and supervisor
regressions are authored, including file custody, original commit roots, exact retry,
policy withdrawal, crash-gap recovery, mid-sweep changes, corruption and source
continuity and ordered IPC announcements. A real executable-RGB-model regression
compares uncalibrated and measured-profile supervisor ticks, exact publication
bindings, continuing incident updates and cold outbox recovery. Independent source/API
review caught and removed a refusal broadcast that could reorder canonical announcements.
Changed Rust sources passed pinned nightly-2026-08-31 parsing/formatting checks and
locked dependency fetching completed. Both the bounded daemon test build and a lighter
`cargo check --tests` stopped when rustc was externally SIGKILLed compiling unchanged
Asupersync 0.5.0, before daemon source diagnostics or test execution. The watchdog did
not fire and the kill cause is unconfirmed. Native type checking and all 27 new tests
remain unverified; queued push CI does not supply a passing receipt or release qualification.

## Evidence handling in cross-camera events, retained footage and storage sweeps — 2026-11-29

Live corroboration holds observations that share a source digest. Bidirectional transit uses
capture intervals to establish direction, and homography matches use a stable observation
order. A simultaneous point sample cannot establish direction in a two-way corridor.
The retained footage query now identifies current event revisions that explicitly cite a
capsule on the returned page, including the relation of each evidence edge. On a page with
more than 64 links, the response marks the entire link list unknown and retains the footage
handles and their continuation. The decision digest binds whether the list was complete.
Retained raw-media admission requires the reserved privacy object
to have a valid authority-plane generation history in ledger order.

A requested storage scrub now retains its operation across budgeted maintenance ticks until
the sweep finishes or observes an empty inventory. Later requests wait for a fresh sweep.
Interrupted owners remain identifiable for reconciliation. The receipt distinguishes a clean
complete inventory from drift, an empty inventory and verification failures.

On pinned nightly-2026-08-31, nine live-corroboration module tests and seven contract tests
passed in a component build using the actual matching implementation. An independent interval
calculation checked 59,584 timing and order combinations. Six isolated mask-history tests
passed against real evidence batches. Two native footage-query tests ran the production
result module with an in-memory snapshot, including the 64/65-link boundary. Five scrub
ownership tests passed with simulated storage reports and journal failures.

The locked daemon type check stopped in the unchanged Asupersync 0.5.0 dependency with
SIGKILL. The component checks do not qualify daemon restart, deployment I/O or the full
CLI path. The repository-wide manifest audit also reports existing discrepancies outside
these changes.

## Canonical privacy authority reaches live daemon perception — 2026-11-29

Ordinary perception and explicit retained-frame probes now resolve the existing
canonical per-sensor privacy declarations from one immutable projection snapshot.
Missing declarations produce an explicit NoPolicy binding; missing, corrupt, deleted,
oversized, cross-sensor or resolution-mismatched policy custody refuses analytics.
One bounded read allowance covers admission and the final custody reread, and the
existing forwarding/retention gate checks exact policy generations again at publication.

Declared regions are masked in copied luma or RGB inputs before motion baselines and
model inference. Detector proposals touching masked pixel support are excluded before
native tracking, and unsupported synthetic hints cannot bypass an active policy.
Policy changes clear affected baselines, local associations and matching observations,
including cameras absent from the current frame batch, while retaining independent
clock evidence and stale-source watermarks. The concurrent live-tracking and isolated
probe implementation is preserved; probes do not enter live corroboration.

Canonical frame and epoch proofs bind the original source, exact policy generation
and masked input. Model and cascade lineage objects are retained for every masked
epoch, even when no current event exists, so later cross-camera events cannot name
unretained privacy provenance. Any admission, proof-retention or publication failure
invalidates cached privacy observations. Nonempty proof writes honor pinned capacity.
The projection boundary accepts privacy authority only with its exact family,
Authority plane and PrivacyMask payload, including legacy-resolved inputs.

A declared mask conservatively prevents a whole-primary-zone Covered claim because
the named zone lacks geometry proving disjointness. Privacy refusals publish
NotObservable while preserving physical camera liveness, real gaps and health
conflicts; repeated refusals reassert coverage after fresh unmasked source updates.
Capture custody continues on privacy refusals, and tick reports and health deltas
expose the refusal. Original encoded footage remains the immutable source.

**Verification boundary:** regression suites cover actual masked model inputs, motion,
tracking and generation resets; real canonical policy custody, restart, corruption,
deletion, read allowances and pinned capacity; supervisor admission, retained proofs
and refusal recovery; and wrong-plane/family projection rejection before ledger append.
Final changed Rust sources passed pinned nightly-2026-08-31 rustfmt parsing/formatting
and reconstructed-byte SHA-256 checks. Native compilation and execution of these tests
remain unverified after the shared-disk floor stopped the bounded build before project
code. No additional build was started while free disk stayed below that floor.
This advances INV-017/INV-072 live enforcement without claiming full privacy or
cross-platform release qualification.

## Retained native events expose privacy-screened camera images — 2026-11-29

The existing H3 event request can now discover native daemon footage from the exact
current event revision and active canonical source pins. It preserves the complete
event witness, distinguishes that witness from its FSPP index digest, and verifies
the current event object and hold declarations through the native canonical reducer.
Each source must pass current import, catalog generation, permanent deletion, exact
frame integrity and privacy checks. Raw-frame or whole-chunk citations select only
frames inside the event interval and attributed camera scope.

A bounded request can show several camera imports: default selection gives each
matching import a frame before repeating one, under the existing global four-frame
limit. Numeric frame indices refuse an ambiguous multi-import event; an exact
import target remains available. Each derivative keeps its own actual import, frame
position, stream/generation, source digest, native decoder and current mask receipt.
No SensorCapsule is fabricated.

The same immutable owner retains all source obligations. The complete event payload
is explicitly read and enrolled alongside media and metadata, so corruption or
deletion of that payload cannot evade final verification behind an intact index.
All opened candidate media, including sources omitted by the output cap, are charged
and rehashed before release. H3 prices actual native read bytes after final custody
and context-only session revalidation. Launcher/capability gates and pre-crop masking
remain mandatory for every selected camera.

**Verification boundary:** nine selector/citation regressions and eight additional
real daemon-to-visual regressions are authored, alongside the two earlier event-reader
regressions. Coverage includes multi-camera masking, exact revision/gates, ambiguous
indices, deleted contributing imports, logical-frame and complete event deletion,
post-decode event corruption at a caller callback, no-write reads, and discovery/final
read accounting. These native tests have not run: the pinned Asupersync compile was
SIGKILLed and the execution host became unavailable. Independent source/API review
found and fixed the missing complete-event final-readback obligation. Recovered
blobs and changed-file manifest hashes were verified through GitHub. Full integration
and release qualification remain pending.

The next substantive gaps identified in this session remain manifest admission of
measured detector-bound calibration, continuing incident revisions with a bounded
daemon notification outbox, and requested scrubs that retain ownership through a
complete bounded sweep. Partial scrub work was excluded from these commits.

This native path requires active source pins, currently produced for corroborated
events. Unpinned native candidates, dependent inter-picture decode, durable H2/H3
disclosure/session charging and broad H0–H4 qualification remain open. See
[native visual hydration](docs/NATIVE_VISUAL_HYDRATION.md). This advances
`fss-x4a.5.34` and `fss-x4a.30.3.28` without closing those broad requirements.

## Repair obligations preserve source custody through retention — 2026-11-29

Unresolved canonical storage diagnoses now protect their exact media or import-metadata
closure from retention. Unattributed findings protect closures in the diagnosed pack;
every diagnosed pack is excluded from fresh and resumed physical compaction. Healthy
unrelated footage remains eligible for normal eviction. Existing camera quota and
retention forecasts account for the actual obligation pins.

Reopen reconstructs custody from the exact canonical diagnosis object, retained batch,
obligation payload and typed witness. Site, object, operation and predicate bindings
must agree. Projection aliases cannot authorize release. Pending, indeterminate, failed
and cancelled repairs remain protected; only an explicitly verified resolution with
a proof digest releases custody. A later clean scrub does not settle the diagnosis.
Interrupted retirement replay checks these protections before creating an irreversible
object tombstone.

Recovery bounds identities, canonical proof work and metadata reads. Incomplete scrub
publication fences retention across all publication waves; new forwarded diagnoses
require verified reopen before the owner resumes retention. Cached typed scopes omit
diagnostic prose, which remains in the immutable witness.

**Verification boundary:** eight focused regressions were authored for exact-object
and pack scope, shared packs, restart/rebuild, clean sweeps, terminal repair states,
camera quota accounting, aliased authority, interrupted retirement and invalid witnesses.
All 11 final changed Rust files passed parsing/formatting with pinned
nightly-2026-08-31 rustfmt and their reconstructed bytes were checked with SHA-256.
Native tests and type checking remain unverified: the resource-bounded daemon check
stopped in unchanged proc-macro2 before project code when shared disk crossed its
2 GiB floor. The host subsequently disconnected and returned with less than 400 MiB
free, so no further build was started. This adds custody protection, not an automatic
repair executor or a release-qualification claim.

## Native live tracking and isolated retained-frame probes — 2026-11-29

The daemon now associates real detector outputs across frames using the existing
checked native tracker and its exact input-to-track assignment witnesses. Track IDs
are local associations, remain stable across consecutive observations, and never
replace the original detection bounds, score, class, source digest or model receipt.
Coasting predictions do not become source observations.

Association is bounded to 128 active tracks/detections per camera across all classes.
Each frame prepares tracking and corroboration together; refusal leaves prior
associations, clock state, matching window and ID allocation unchanged. Source or
model changes, geometry/zone changes, sequence gaps, clock regressions/steps, health
exclusion and long source gaps retire continuity. Generation changes reset clock
estimation; genuine raw clock reversals retain their anomalies while removing old
matchable observations. Canonical StreamId validation now agrees across tracking
and live observation admission.

Forced probes run a temporary cascade with the existing masks, quotas and resident
model pool. They produce source-bound inference receipts without advancing live
motion, sentinel cadence, tracking, clock samples or corroboration. Stale/conflicting
live source inputs and mixed-generation epochs refuse before Stage-1 mutation;
the native model pool's existing duplicate-input preflight remains authoritative.

Camera-start admission also reserves journal room for its original-owner outcome,
preventing near-capacity dispatch from consuming the space needed to retain the
result. Connected, already-connected, pending and unavailable outcomes retain inert
retry/restart semantics.

**Verification boundary:** 44 actual-source component tests passed before the host
outage: 10 new daemon tracking composition tests and 34 existing native tracker tests,
linked against the real compiled fss-core. The subsequent factored source-admission
guard and canonical stream-ID alignment were independently source-reviewed but not
recompiled. The final source includes 11 tracking component tests, 10 perception
integration tests and two new camera-start journal tests; the integration tests and
the added long-ID case remain unexecuted. Recovered GitHub blobs were read back
byte-for-byte and checked against their manifest hashes. Full daemon compilation
remains blocked by the unchanged Asupersync compiler SIGKILL and execution-host loss.

IDs are unique within one PerceptionEngine lifetime; restart-persistent allocation,
incident revision coalescing, measured detector-calibration deployment and automatic
notification handoff remain separate open work. This advances the live tracking
portion of `fss-x4a.15.2` without claiming that broader bead is complete.

## Native daemon event views preserve the complete committed revision — 2026-11-29

Cold orientation, explanation and evidence hydration now read the complete native
event revision named by the canonical FSPP index. Previously this path reconstructed
a summary with empty evidence and model receipts, discarded uncertainty and tracks,
and invented probability bounds. The reader now preserves the original event and
verifies its revision witness, generation, identity, state, kind, interval, zones and
supersession against the index. Missing source custody or contradictory metadata
refuses the read. Migrated plain canonical payloads and legacy manifest roots remain
supported.

The core revision-byte encoder/decoder shares the exact existing domain-separated
digest contract with daemon storage. It checks both domain labels, complete canonical
encoding, trailing bytes and event invariants. Native event roots now name their actual
source revision rather than the FSPP wrapper.

**Verification boundary:** the real dependency-free `fss-core` library compiled on
the pinned nightly. Five exact-source tests linked against that library passed
(three new revision-custody regressions and two existing corroboration checks).
Two real daemon publication/immutable-read regressions are authored; they have not
run. The one-job, no-debug, nonincremental daemon check was killed by SIGKILL while
compiling unchanged `asupersync 0.5.0`, before reaching daemon code. The execution
host subsequently became unavailable; the complete patch was recovered through
GitHub from the inspected source. Full native and release qualification remain open.

## Canonical repair debt reaches agent deployment views — 2026-11-28

Cold deployment reads now merge canonical obligation records with the requested
effect-journal prefix. Existing orientation, status, attention and explanation
views can therefore expose storage repair debt after restart. Historical reads
use only their requested committed prefixes; missing effect history preserves
known canonical debt while leaving additional effects and obligations unknown.

Every obligation revision is rehashed and decoded under the existing cancellation
and metadata allowance, with additional finite identity, revision and byte bounds.
Object, obligation, operation and terminal-predicate bindings cannot change across
generations. Exact mirrors deduplicate; conflicting histories, unavailable payloads,
terminal-state changes or replacement terminal proofs explicitly refuse the read.
Native FSPP and legacy obligation encodings are supported without a new transport
or receipt vocabulary.

**Verification boundary:** six reader regressions are authored against real
committed deployment histories. Independent source/API review, pinned nightly
format checks for the six bridge files and three new daemon files, and changed
range checks passed. Native integration tests have not run: earlier pinned builds
were SIGKILLed in unchanged dependencies, and the recovered host's daemon check
was deliberately stopped while unchanged `asupersync` consumed most available
memory. A separate unchanged `fss-core` build passed, but does not qualify these
features. Full feature and release qualification remain pending.
See [storage integrity obligations](docs/STORAGE_INTEGRITY_OBLIGATIONS.md).


## H2/H3 enforce admitted sessions and actual descriptor pins — 2026-11-28

The bounded analytic and visual hydration paths now admit every supplied session
through its native read-only owner before trusting its capabilities. Admission checks
the principal, lifetime, current read grants, workspace, journal and independent ROOT
pin. Explicit grants cannot resurrect an inadmissible supplied session. Optional
generation and complete current-anchor preconditions are enforced.

Event descriptor pins are reconstructed by the actual H0 compiler using the admitted
session expiry and exact retained revision. A mismatched pin refuses before selected
provenance or media access. Import descriptor pins explicitly refuse because no native
H0 import descriptor contract exists. Direct import hydration with explicit operator
grants and no session remains supported.

Final session observation follows source closure without another caller callback.
It binds the full session, workspace revision, journal tip and actual retained ROOT
pin, including changes between valid ancestor pins. Newly incomplete authority or
effect tails withhold the answer. Journal and ROOT reads share the source owner's
cumulative allowance, checked before I/O, with failed owners permanently invalidated.

**Verification boundary:** 17 focused regressions are authored and independently
source/API reviewed. The CLI/MCP contract uses a real evidence-clock session and H0
delivery, with a separate runtime-session refusal/no-write case. Native compilation,
test execution and pinned formatting remain unverified after execution-host resource
failures. Runtime-only sessions that this read-only evidence-clock owner cannot admit
refuse explicitly. This validates preconditions for the separate bounded H2/H3 profile;
native descriptor expansion, durable disclosure receipts, lifetime session-token
charging and full runtime-session integration remain open. See
[hydration descriptor binding](docs/HYDRATION_DESCRIPTOR_BINDING.md). This advances
`fss-x4a.5.34` and `fss-x4a.30.3.28` / INV-086 without closing those broad beads.

## Native hydration refuses deleted logical frame members — 2026-11-28

Native visual hydration now checks the selected FSMC member's encoded-frame
digest against canonical and permanent object-deletion authority before frame
verification or decoding. Checking only the containing chunk was insufficient:
a chunk could survive after one of its logical frames was tombstoned. Repeated
positions containing the same deleted bytes are both refused. Existing final
catalog revalidation also detects tombstones added during processing.

**Verification boundary:** the narrow fix and one new repeated-frame/no-mutation
regression passed independent source/API review and exact blob/manifest checks.
Pinned nightly syntax parsing subsequently passed for the three changed native
files. The regression first asserts successful hydration of both frame positions,
then verifies deletion refusals without storage mutation. Native test execution and
format compliance remain unverified; no native or release qualification is claimed.
The independently published native hydration feature and its current receipt
encodings are preserved.
See [native visual hydration](docs/NATIVE_VISUAL_HYDRATION.md).

## Scrub failures retain canonical repair obligations — 2026-11-28

Daemon maintenance now performs its bounded integrity observation before retention
or compaction can fail on a missing or corrupt sealed pack. Each distinct finding
creates a Pending canonical repair obligation and a self-contained diagnosis
witness. Stable identities bind site, pack, offset, failure kind and optional
object digest; repeated observations deduplicate across ticks, restart and
projection rebuild. A later clean scan does not resolve repair debt or supply a
repair proof.

Publication uses bounded groups of at most 128 findings, persists each group
through the existing commit combiner, and propagates admission/publication errors.
The detected IPC failure is visible before publication is attempted. The doctor
receipt retains the pre-maintenance historical anchor. A finished frozen cohort
with unverified newly sealed packs remains Running rather than Completed.

**Verification boundary:** independent source/API review and exact blob/manifest
hash checks completed. Five repair-debt regressions and one live-sealing IPC
regression are authored against real storage. Pinned nightly format checks now
pass for the three new daemon files. Native tests remain unrun after pinned Cargo
attempts were killed in unchanged dependencies and the recovered host's next
daemon check was stopped to avoid another memory outage. Existing maintenance
errors remain errors after diagnosis, and this change does not implement automatic
repair, global retention quarantine or physical-media qualification.
See [storage integrity obligations](docs/STORAGE_INTEGRITY_OBLIGATIONS.md).

## Native recorded footage supports privacy-screened H3 viewing — 2026-11-28

The existing H3 visual hydrator can now read an exact native daemon import and
selected FSMC frame indices, producing bounded JPEG derivatives with the required
launcher grant and capability. It verifies canonical FSPP import visibility, the
current object revision, live GOP catalog generation, permanent deletion history,
complete source chunk and exact frame bytes. The native privacy wrapper is resolved
before decoding and masking precedes crop, resize and encoding.

Canonical projection replay owns deletion aliases, including named deletion,
reimport and subsequent deletion of an older object alias. Native provenance names
the actual root, import, chunk, stream generation, sequence, host-monotonic timestamp
and original encoded bytes. Native frame receipts use their own registered domain;
they never invent a SensorCapsule. Legacy file-import receipt bytes remain unchanged.

Final source, catalog, deletion and ledger revalidation precede release. The last
caller callback occurs before the final authority observation, preventing a callback
from inserting a new privacy declaration after the observed head was captured.
Supported native frames are JPEG and self-contained AVC IDR / HEVC IRAP with in-band
configuration. Inter-predicted frames, ambiguous custody, mixed unsupported metadata
and unavailable source refuse.

**Verification boundary:** 15 focused native daemon/codec/privacy/deletion regressions
are authored and independently source/API reviewed, including the final-callback
privacy race and conservative video-chroma masking. Native compilation, test execution and pinned formatting remain
unverified after compiler SIGKILL and repeated execution-host failures. Native source
reads use the existing cumulative allowance; pre-existing broad v2 cold metadata
scans are not newly claimed as fully accounted work. Direct native import targets
are supported; event source discovery remains the existing capsule/file path.
Native H0 descriptor pins are explicitly refused because no native import descriptor
contract exists. See [native visual hydration](docs/NATIVE_VISUAL_HYDRATION.md).
This advances `fss-x4a.5.34` and `fss-x4a.30.3.28` / INV-086 without closing the
broader semantic-hydration or release qualification work.

## Streaming scrubber makes bounded progress over real pack sizes — 2026-11-28

Background scrubbing now resumes inside physical record headers, payloads, CRCs and
footer fields. A record larger than one tick's allowance no longer stalls a sweep.
Each requested read is charged before I/O, including failed reads; footer validation
and the whole-pack hash share the sequential byte budget instead of rereading the
pack outside it. Exact footer entries must form the canonical physical inventory.

A sweep preserves its first defect across later passes, so a later healthy pack
cannot erase an earlier failure. File identity and metadata are checked across
continuations and against the final pathname; changed inventory forces degraded
coverage. Cancellation is checked during streaming and after final observations.
The existing report v1 bytes remain unchanged. New `last_pass_work()` accounting
separates actual attempted work from integrity checks completed in that pass.

**Verification boundary:** focused streaming, corruption, cancellation, file replacement
and inventory-drift regressions are authored and independently source/API reviewed.
Native execution and pinned formatting remain unverified: the build host killed the
pinned compiler in unchanged `nix`, reset, and subsequently exhausted shared disk.
No test pass or release qualification is claimed for these new source bytes. This
advances WP-070 / `fss-x4a.13`; archive repair, replication and field qualification
remain open. See [streaming scrubber](docs/PACK_STREAMING_SCRUBBER.md).

## Camera stop verifies acquisition closure and retains the final GOP — 2026-11-28

The original local camera-stop executor now checks that the driver has no active
session, drains sensor work and the admitted bounded source ring, publishes its final
partial GOP, and observes canonical offline liveness before retaining a successful
historical outcome. The receipt binds stream generation, already-stopped status,
liveness digest and commit sequence to the original observation anchor. A disconnect
that returns with a live session cannot publish success. Partial failures remain
indeterminate, and unavailable cameras produce a known unsuccessful outcome.

Admission reserves the extra durable receipt before the effect can start. Exact keyed
retries and restart recovery replay that original observation without stopping a
reopened camera. A new stop of an already stopped camera settles pending source without
adding another coverage gap. Existing IPC/journal bytes stay unchanged; new outcome
postcondition tags are additive. This advances `fss-x4a.30.1.7` / INV-007; it does not
claim camera power control, daemon-wide shutdown verification, other control-family
postconditions, physical-camera validation or release qualification.

**Verification boundary:** focused IPC and daemon fault/restart/source-tail regressions
are authored. The revised outcome schema passed the repository schema validator and
changed-range checks passed. The first pinned native build was killed in unchanged
`nix` before reaching these changes; native verification is pending restoration of
the resource-constrained execution host. See [control retries](docs/daemon_control_retries.md)
for exact scope and compatibility.

## Catalog replay rejects invalid lifecycle transitions — 2026-11-28

Catalog recovery now enforces writer lifecycle constraints: publication cannot reuse
or resurrect a root identifier, supersession requires a live predecessor and unused
successor, and tombstones require an existing non-tombstoned root and SHA-256 reason.
Snapshot decoding bounds declared counts by available bytes and rejects duplicate
root identifiers. A new pure read-only catalog/deletion decoder observes caller-bounded
complete inputs without writer creation, recovery writes or torn-tail truncation.
Callers retain responsibility for I/O budgets, canonical authority and final revalidation.

**Verification boundary:** 16 component tests passed against the authored production
catalog/writer/decoder changes before the execution outage, including the three
repository contracts and corruption/lifecycle cases. The recovered source patch was
reviewed through GitHub, but native formatting, Cargo and integration could not be
rerun. Pinned builds were SIGKILLed in unchanged asupersync before changed native APIs.
See [catalog observation](docs/CATALOG_CUSTODY_OBSERVATION.md) for exact scope and
[continuation notes](docs/SESSION_CONTINUATION_2026-11-28.md) for the outage history
and subsequent recovery of the streaming scrubber and native H3 work documented above.

## Snapshot controls verify exact retained source — 2026-11-28

The original `snapshot_camera` executor now carries its selected immutable buffered
frame through the normal ingestion cursor, GOP publication, canonical import proof
and verified disk readback. A complete match produces the existing typed
`snapshot_retained` outcome with the source generation/sequence, exact encoded
length/digest, chunk and metadata digests, frame index, original import sequence and
canonical observation anchor. This connects the previously landed IPC receipt to
its live producer. It proves historical encoded-source custody, not a new device
exposure or a future retention hold.

Readback checks the current canonical object revision, live GOP descriptor, retained
metadata, complete media chunk and the selected frame's actual bytes, flags and
timestamp. Repeated identical images cannot substitute another sequence. The catalog
fence prevents retirement/replacement during verification, while the daemon retention
gate excludes competing publication and hold changes. Outcomes retain the verified
read cut; exact keyed retries and restart recovery replay the original receipt without
recapturing, flushing or replacing its observation context.

Source lookup now uses the existing per-stream index backwards, inspecting at most
64 candidates plus one truncation peek. Every candidate consumes the allowance;
missing or misbound index rows refuse. An exact positive proof may succeed within
that allowance, while an exhausted search without proof cannot claim absence.
Verified pack reads and canonical history proofs have cumulative byte/work budgets.
The fenced live root must match the current canonical import generation, preventing
an identical newer reimport from inheriting an older publication. Retention pressure
still permits read-only proof of already-retained selected footage without changing
ring cursors or writing a GOP; normal recording retains publish-before-lookup order.
See [snapshot custody](docs/DAEMON_SNAPSHOT_CUSTODY.md) for exact bounds and failures.

**Verification boundary:** four exact-source lookup tests passed against the native
core types and production query/index bodies, including scope, ordering, truncation,
nonmatching-row accounting and corrupt-index identity. Eight storage regressions,
expanded original-owner retry/restart and pressure/no-write regressions, and the
concurrent pack-retirement test are authored but unexecuted. Full daemon/storage/pack integration remains blocked
by both pinned builds being SIGKILLed in unchanged `asupersync 0.5.0`. Independent
source/API/lock-order review, new-source formatting and changed-range checks passed.
This advances `fss-x4a.30.1.7` / INV-007; other control postconditions, broader bead
closure, physical-camera validation and release qualification remain open.

Changed paths pass staged integrity coverage. The whole-tree manifest audit still
reports pre-existing drift: 13 unchanged proof-file digest mismatches, obsolete or
excluded manifest paths, and four already-tracked unmanifested standalone graph
files. These were checked against the session's initial main commit; this work does
not regenerate historical proof inventory or claim a clean whole-tree audit.

## Live perception preserves source identity and clock evidence — 2026-11-28

The live cascade-to-fusion bridge now observes each incoming frame's clock sample
exactly once, including Stage-1 skips. Previously detector frames submitted the same
sample a second time while ingesting detections, manufacturing nonmonotonic timing
anomalies and displacing real samples. Multi-object receipts now reserve the entire
detection-ID range before publication; following frames cannot reuse the extra IDs.
Identity exhaustion refuses before publishing a partial detection receipt.

An explicit detector probe retains the buffered frame's original sequence, digest
and random-access flag. Its new inference epoch already provides execution identity;
the previous billion-offset sequence and fabricated keyframe flag are removed.
Reprocessing a buffer adds no clock samples. Its capture bounds conservatively
contain both the original receive envelope and the current offset/drift estimate.
Real incoming clock reversals remain visible, and uncalibrated detections continue
to hold rather than acquire alert authority.

**Verification boundary:** five tests passed using unchanged production boundary
method bodies, the complete native live-corroboration implementation and actual
core/fusion crates. They cover multi-object timing, five distinct source IDs through
cross-camera event publication, exhaustion refusal, real reversals and buffered
uncertainty preservation. These tests use scripted detector receipts and omit the
manifest/model executor. The sixth full model-probe test is authored but unexecuted;
full daemon compilation remains blocked in unchanged `asupersync 0.5.0`. Independent
source/API review and pinned formatting passed. This advances `fss-808pm` and the
live perception path without claiming trained-model, physical-camera or release
qualification, or closing the broad bead.

## HTTP camera transfer framing in the supervised daemon — 2026-11-28

The live `onvif_http` adapter now composes the existing native HTTP, multipart and
JPEG parsers before pixel decoding. Chunk sizes, trailers and MIME wrappers never
enter retained JPEG source bytes. Content-Length snapshots finish on their declared
length even on keepalive connections; close-delimited snapshots require observed
socket EOF. A completed JPEG alone cannot certify a truncated response. Ongoing
multipart frames require a valid following delimiter, and the final part also waits
for HTTP completion. Conflicting lengths, unsupported transfer/content codings,
malformed chunks, missing terminators and trailing bytes refuse the generation.

Socket work and parser work yield within explicit per-poll limits. The raw transport
buffer is bounded to 64 KiB, JPEG payloads to 8 MiB, and unread suffixes remain owned
until consumed. Disconnect drops partial response state; reconnect binds a new
generation. Credentials are cleared after request transmission or session teardown.
The admitted representations are `image/jpeg` without parameters and native
`multipart/x-mixed-replace`; no new external HTTP or codec dependency is introduced.

**Verification boundary:** all six new deterministic decoder tests passed with the
exact production module and actual core/MJPEG crates on the pinned nightly. They
exercise every transport split, source maps, framing completion, malformed/truncated
input, header bounds and authentication refusal. Three additional exact-source
bounded read/write unit tests passed, including interrupted-call yielding and
backpressure without invented EOF. Five actual-driver loopback tests are authored;
full daemon execution remains
unverified because both normal and reduced-debug builds were SIGKILLed compiling
unchanged `asupersync 0.5.0`, before this crate. This advances the acquisition portion
of `fss-vit-je36t.5` / `fss-x4a.12`; those broad requirements remain open. No physical
camera, fleet uptime or release qualification is claimed. Pinned formatting and all
67 schema-validator tests passed; stale count and implemented-owner expectations
were reconciled against the existing registry alongside the one new digest domain.

## Native HEVC acquisition in the supervised daemon — 2026-11-28

The explicit `rtsp_hevc` camera adapter now connects the existing native RTSP/TCP
HEVC owner and pure-Rust decoder to daemon camera frames, ring fan-out, perception
input, original-source storage and generation-scoped reconnect. Existing `rtsp`
configuration keeps its AVC meaning. HEVC admission requires one selected SDP
VPS/SPS/PPS tuple and native Main 8-bit 4:2:0 syntax within the existing codec limits.
It uses the normal RTSP vault family and realm-pinned Digest authentication.

A bounded decode-index association joins reordered native output with each original
encoded access unit, digest and timestamp, then releases frames in source decode
order. Original H265 bytes and codec identity pass through the existing storage
writer. Signed RTP timestamp extension admits B-picture reordering and ordinary
wrap while keeping media time separate from host receipt and physical capture
claims. Pending ownership is limited to 32 source pictures, 128 MiB aggregate and
32 MiB per access unit.

Complete EOF tails drain before disconnect. Loss, incomplete source pictures,
configuration drift, unsupported syntax, ambiguous timestamp epochs and bounded
resource failures refuse the generation. Independent review also identified and
fixed standalone EOS after AUD and discarded parameter-only prefixes: neither
can let later pictures silently reuse stale decoder references/configuration.
This first lane conservatively refuses nonterminal metadata retirement and
parameter-before-AUD layouts. In-band configuration renegotiation, Main10, UDP
and companion-track setup remain outside the admitted profile.

**Verification boundary:** the exact production decoder module compiled with the
actual core/packet/HEVC crates and all three component tests passed: source/pixel
association against the independent oracle, clock wrap/ambiguity, and explicit
configuration/truncation/profile refusals. Five additional native daemon/network
test functions are authored but unexecuted, covering loopback acquisition, storage
reopen, credentials, manifest identity and sequence boundaries. Full integration
remains blocked by shared-host resource failures. Source reviews and most pinned
formatting completed; the final small metadata-retirement addition still needs its
normal formatting/build check. No live camera, fleet, uptime or release qualification
is claimed. See `docs/DAEMON_HEVC_ACQUISITION.md`. Broad `fss-x4a.12` and
`fss-vit-je36t.5` remain open.

## Durable original-owner control outcomes — 2026-11-28

Exact keyed retries now expose a retained owner observation independently of dispatch
progress. Manifest reload records the exact approved applied/unchanged transition or a
closed refusal reason with its retained active generation and parsed candidate when
available. Snapshot requests explicitly record unavailable-camera, missing-frame and
retention-blocked outcomes. A frame digest or GOP flush alone cannot certify custody
of the exact requested snapshot; the subsequent exact-source producer described above
adds verified readback. Other controls retain their existing unverified progress until
their own postconditions are implemented.

The immutable receipt binds original operation, approval, camera scope and the canonical
head observed with the postcondition. Its anchor describes observation context rather
than asserting that the effect was committed into that evidence head. Both durable
journal validation and the operational client recompute successful reload approval
from the exact deployment/root/generation pair. The client exposes known outcome and
verified success separately, preserves the original retry key and input anchor, and
includes receipt/observation digests in proof pointers. Its decision fingerprint now
distinguishes a later observed result from an earlier admission of the same intent.

Only the original live executor can append an outcome between durable dispatch and
subsystem return. Admission reserves capacity for the extra record, invalid or duplicate
observations refuse, and append uncertainty fences the owner. Restart replays existing
receipts without executing controls or manufacturing missing outcomes from current
configuration. Historical success never certifies present state. Additive IPC response
tag 11 and journal tag 6 leave legacy response/admission bytes unchanged; unsupported
older readers must refuse new records. The history inspection schema adds an optional
nullable outcome and the new outcome contract has its own schema and digest domain.

**Verification boundary:** the exact production IPC codec modules compiled with
actual `fss-core` and passed all ten original wire/receipt tests (four outcome,
six existing wire contracts). Source/API review, pinned formatting and the
210-schema catalog check also passed. This component result does not validate
the live server, durable journal/supervisor or CLI integration; those tests remain
unexecuted after repeated shared-host resource failures. The exact checks and
focused continuation are recorded in `docs/daemon_control_retries.md`. This advances
`fss-x4a.30.1.7` / INV-007. The subsequent exact-source snapshot section states its
separate implementation and verification boundary; the remaining control families
and explicit operator resumption remain open. No broad bead closure or release
qualification is claimed.

## Recoverable exact daemon retirement across storage boundaries — 2026-11-27

Each new canonical source retirement now commits a bounded immutable intent alongside
its unchanged FootageImport deletion payload. The canonical v2 object ID binds the
intent digest; intent bytes preserve the original full-plan digest, evaluation time,
source, complete selected GOP catalog descriptors and metadata closure, byte/sensor
accounting and original reasons. Whole-pass validation precedes the first chunk; each
proposal commits at most 256 independently recoverable source groups.

Storage reopen and maintenance discover pending work only from committed authority
objects, verify target/validity/encoding, then revalidate exact catalog identity and
current protections under the publication fence. Partial canonical and catalog prefixes
resume their original scope and reasons without another canonical deletion. A staged
child or absent row alone grants no recovery authority. New holds, metadata references
or a newer visible import defer cleanup; changed/superseded descriptors refuse. Shared
source groups remain protected together, including against the legacy per-root path.

Admission and recovery enforce 256 roots / 256 KiB per intent and an aggregate pending
inventory of 65,536 intents / 64 MiB encoded bytes, including previously deferred work.
An uncertain combiner acknowledgement fences further retention in that owner until
reopen and canonical replay. Existing FSPP deletion payload and catalog encodings remain
unchanged; FSDR v1 and the v2 deletion/request identities are additive. Canonical replay
metadata stays retained. Matching recovery code is required for this new contract.

Thirteen new regression functions cover canonical-to-catalog crash recovery, the first
256-target chunk of a larger pass, lost acknowledgements, later source/metadata holds,
all four external reference forms, staged/legacy non-authority, reimport and catalog
substitution, partial catalog reasons, shared-source fallback protection and strict
intent decoding/authority discovery.

**Verification boundary:** independent source and lifecycle review identified and
fixed grouped fallback and cumulative-bound gaps; pinned nightly formatting parsed
all five storage/pack files. The integrated native check passed `fss-core` but was killed by SIGKILL while compiling
unchanged `asupersync`, before reaching the modified storage targets. Retention tests remain unexecuted; the
separate codec-only IPC pass described below does not validate this recovery path.
Authored regressions and source review alone do not qualify a release. This advances
`fss-vit-je36t.6` / `fss-x4a.13` without closing those broad custody requirements.

## Exact manifest generation approval through daemon IPC and MCP — 2026-11-27

Manifest reload now previews the configured source through the live daemon and seals
deployment, root, active configuration and candidate configuration into one approval.
The typed operational executor and MCP plan expose both canonical manifest digests.
Commit requires the original explicit retry key and approval and does not silently
preview another candidate. Fresh unkeyed or generic operation-only reloads refuse.

Retained key lookup precedes source reads, preserving inspection after file replacement,
file removal or restart. Fresh admission checks both generations and rechecks source
and active identity after bounded file I/O. At dispatch, the supervisor independently
checks its actual active generation and one owned parsed candidate against the retained
approval before changing live owners. It applies that same snapshot and publishes the
new active digest afterward. Existing restart-required fields remain disallowed.

IPC request tag 8 and response tag 10 are additive; keyed intake and journal encodings
are unchanged. Approval identity follows canonical parsed fields, not JSON whitespace.
Regression coverage includes authority/correlation checks, source drift before admission
and dispatch, competing queued generations, original retries after source removal and
restart, changed-intent key conflicts, offline preview refusal, and source replacement
during application without substitution of the approved snapshot.

**Verification boundary:** independent production/API review and pinned nightly
formatting cover the changed reload/IPC/client files. A current-head IPC test attempt was killed by SIGKILL in unchanged `syn`.
A second integrated check passed `fss-core` but was killed compiling unchanged
`asupersync` before reaching modified integration targets. A separate temporary harness
compiled the unchanged production IPC codec modules and actual `fss-core`, then ran the
exact six `ipc_wire_protocol.rs` tests: 6 passed, 0 failed. No runtime/server mocks or
production feature changes were used. This validates the selected codecs and wire tests,
not client/server integration, daemon reload or retention recovery. A broader prior-path
format check found other outstanding differences. Full compilation, integration test
execution and release qualification remain open.

This advances `fss-x4a.30.1.7` / INV-007. Durable semantic outcome verification and
operator-authorized resumption remain separate work. Admission and subsystem return
still do not certify that a reload succeeded. See `docs/daemon_control_retries.md`.

## Explicit camera-control retry keys and truthful client outcomes — 2026-11-27

Operational camera-supervision previews now return a request key bound to deployment
root, principal, complete input ledger anchor and exact approval. Commit requires the
explicit key and preserves it across unrelated anchor changes. A distinct intentional
operation may supply a distinct key during preview. The MCP plan/commit tool schemas
now advertise the bounded camera-control branch, target rules and required commit key.

The typed executor uses durable keyed IPC with no legacy fallback. Replays expose
the original operation ID, retained progress and inert recovered status. Lost replies,
mismatched response IDs, uncertain journal refusals and post-submission cancellation
produce an indeterminate response retaining the original key, approval and input anchor.
Execution boundaries preserve possible admission/dispatch and never infer semantic
completion from a receipt. Successful and failure paths use existing registered recovery
classes. Native unary IPC now checks response correlation before accepting any receipt;
a mismatch reports a protocol error and never resubmits automatically.

Seven new client regression functions cover stable preview keys and explicit retry
after anchor drift, replay uncertainty, oversized transport diagnostics, uncertain
shutdown boundaries, mismatched receipts, MCP key validation, and advertised schemas.
An additional live UDS correlation regression covers mismatched acceptance and recovered
replay receipts, original request tracing, no resubmission, valid status and cancellation
target IDs. Existing offline/live operational fixtures now retain explicit keys; the
process-local owner fixture correctly refuses durable control while telemetry remains
available.

**Verification boundary:** independent source/API and JSON schema/enum reviews found no
blocking issue. Embedded tool schemas parse, and changed-path integrity hashes are
verified. All new Rust regressions remain unexecuted, and native formatting/compilation
remain unverified after disk exhaustion and repeated executor failure. No release
qualification or broad bead closure is claimed.

See `docs/daemon_control_retries.md` for exact retry behavior, compatibility, verification
commands and remaining work. This also records the inherited operational-payload
registration gap: existing opaque intent payloads are accepted by the current universal
envelope, but are not a fully published additive operation profile for consumers that
enforce the narrower operation payload allowlist. Exact reload-candidate binding,
operator resumption and semantic effect verification remain open.

## Durable keyed control admission and inert retry receipts — 2026-11-27

The local daemon IPC now accepts a stable nonzero SHA-256 control retry key. Lookup
and admission share the existing queue lock, so concurrent identical requests create
one retained admission and one queued command. An exact retry returns the original
operation ID and its latest retained boundary without appending history, queueing
or dispatching again. A reused key with changed principal, normalized grants,
operation, target or approval refuses. Verified journal scope binds deployment,
root and ContractBasis; connection and request IDs remain correlations.

Retry inspection precedes fresh queue, shutdown and known-camera admission checks.
The journal reconstructs a bounded key index at startup and rejects duplicate keys.
Recovered controls remain inert, including accepted-but-never-dispatched requests:
a retry receipt does not revive their execution authority. Retained dispatch and
subsystem-return boundaries do not prove semantic completion. Uncertain journal
acknowledgements continue to fence the current owner until verified recovery.

Request tag 7, replay-response tag 9 and keyed admission-record tag 5 are additive.
Legacy request tag 4 and unkeyed record tag 1 retain their byte encoding. Unsupported
handlers and process-local owners refuse keyed control rather than falling back.
Older binaries cannot interpret new keyed requests or keyed history records and
must refuse them; this is not a downgrade-compatible journal. Inspection v1 adds
an optional nullable idempotency_key so older diagnostic output remains valid.

Eleven new regression functions cover wire compatibility, invalid keys, unsupported
owners, exact authority binding, concurrent duplicate admission, full queues and
shutdown, all restart boundaries, ambiguous append acknowledgements, duplicate-key
corruption, and live UDS reconnection.

**Verification boundary:** independent source/API, lock-order, compatibility and
recovery reviews found no blocking issue. Native formatting, compilation and tests
remain unverified because the execution host exhausted disk and the recovered
toolchain could not run before the executor became unavailable again. These
authored regressions are not passing qualification receipts.

This implements a concrete `fss-x4a.30.1.7` / INV-007 retry gap. Canonical device
outcome verification, operator-authorized resumption, immutable reload-candidate
binding, and complete backup/migration custody remain separate work. Existing
unkeyed clients retain their old behavior; the operational client integration above
explicitly carries the preview key into every keyed commit and retry.

## Guarded daemon retention before canonical retirement — 2026-11-27

The daemon now prepares eviction against a stable catalog before committing canonical
footage retirement. A per-store catalog-mutation guard spans deterministic preflight,
a fresh check of catalog-reference pins, canonical retirement and the exact prepared
tombstone batch. A late direct reference to source media or retained import metadata
therefore refuses while the original query rows and canonical head remain intact.
Catalog publication, supersession and other mutations share this guard. Ordinary
object appends and reads remain available so the combiner can retain retirement
metadata without taking the catalog-mutation guard recursively.

Three new regression functions cover all four source/import-metadata reference shapes,
concurrent metadata append with fenced late publication, and dropping an uncommitted
guard without changing evidence. Existing pack reference and daemon retention contracts
remain applicable.

**Verification boundary:** independent source and lock-order reviews found no blocking
issue. The new Rust tests and pinned formatting remain unexecuted: the native build ran
out of disk in unchanged `pkcs8` before reaching the test targets, and the recovered
executor could not load its Rust compiler shared library before disconnecting again.
Source review is not native qualification.

This is a concrete retention correctness increment for `fss-vit-je36t.6` /
`fss-x4a.13`, not a completed cross-store recovery protocol. An I/O failure or interruption
after canonical retirement can still leave partial durable work; exact durable recovery
across canonical history and pack catalogs remains open. Hold authority and
format-specific recursive child closure remain owned by the existing daemon/graph paths.
No on-disk format, deletion authority or release gate was broadened.

## Privacy masks, sealed archives, holdout evaluation and the live cockpit — 2026-11-27

Mask declarations report the number of pixels a replacement would expose, newly mask
or keep masked. A resolution change reports each grid's totals and leaves the pixel
comparison unknown. Ground-zone coverage withholds an absence witness when a projected
zone crosses the horizon or its closed extent can touch a masked pixel. The masked
analysis identity includes this projection rule.

Local and cold archive verification now require the footer to account for the entire
record stream, including its order in the file, header fields, CRC32C and payload SHA-256.
Cold upload checks the approved seal against the bytes selected for encryption before
creating a key or sending a request. Local seal checks the full-file digest before
publishing encrypted output. Encrypted verification checks the inner pack before writing
decrypted output.

The declared-input `fss-evaluate --holdout-manifest` workflow checks the fixed threshold,
the exact holdout clip inventory and separation of property, session and recording IDs.
Its receipt binds the declaration to the evaluation result. Measuring detection quality
still requires independently labeled footage.

The live cockpit clears private frame data on disconnect, unreadable frames and tab
suspension. A fresh stream supplies the replacement frame. All 64 admitted event rows
are inspectable in the browser. A projected corroborated event can retain its lifecycle
state even when the decision summary is unavailable. Counts of independent clusters now
require a matching decision for the committed revision.

All 28 Node dashboard model and controller tests passed. Isolated Linux builds using Rust
1.100.1 passed 23 declared-input evaluator tests, seven archive framing and digest tests,
two privacy tests and the revision-specific fusion test. The privacy tests included a
raster comparison over 2,000 policy pairs. The seven archive tests also passed on the
repository's pinned nightly. A single-job Cargo check of the archive integration target with locked dependencies
stopped when the host killed the compiler in the unchanged `nix` 0.31.4 dependency, before
`fss-pack` compiled. Full workspace integration, hardware testing and multi-target
qualification remain open for this change.

## Receipt certification refuses poisoned projection publication — 2026-11-26

Both current-head and historical receipt certification now acquire the latest projection
through a fallible read-lock accessor. Poisoned publication state is refused rather than
silently recovered as if it were trustworthy. Current-head certification also explicitly
requires the v2 history mode. Ordinary diagnostic snapshots retain their existing behavior.

The regression proves historical recovery still succeeds after old MVCC snapshot eviction,
then poisons publication ownership and requires both proof paths to return LockPoisoned
without changing the canonical head or proposal counters. The older head-only API still
returns no receipt for a historical candidate.

**Verification boundary:** pinned rustfmt, whitespace checks and independent source/API
review passed. Native execution of this projection regression is blocked by SIGKILL in
unchanged asupersync 0.5.0 before the changed target. The separately passing 13-test ledger
receipt suite does not qualify projection publication or daemon control execution.

## Durable bounded-control intake and restart inspection — 2026-11-26

Accepted camera/control commands now retain exact request authority and lifecycle in a
deployment-scoped effect journal with an independently retained trusted-root pin.
Acceptance is durable before queue admission and acknowledgement. Stable operation IDs
derive from retained acceptance sequence and scope, so restart does not reuse process-local
IDs. Immediate and delayed-scrub dispatch boundaries are retained before subsystem work;
returned and cancelled dispositions remain distinct from semantic completion.

Startup verifies complete journal/pin custody and reconstructs indexed history. Missing
or partial pins, divergent roots, malformed progress, scope changes, and lost append
acknowledgements fail closed. Recovered commands remain inert and are never automatically
queued or dispatched. Offline control-history inspection requires existing custody and
reports up to 1,024 entries plus omission counts. Replay itself has separate record,
byte, and read-work ceilings; output bounds do not substitute for those limits.

Ten regression functions cover retained progress and restart, intake/dispatch lost
acknowledgements, reserved terminal-transition capacity, malformed/scope-mismatched history,
partial or missing pins, journal-ahead-of-pin state, real handler acceptance ordering,
empty recovered queues, deferred scrub, and shutdown cancellation.

**Verification boundary:** pinned rustfmt and independent source review passed, including
journal/pin commit-before-ack ordering, dispatch fencing, bounded indexed recovery, and
the offline no-bootstrap path. A fresh single-job metadata-only Cargo check passed the
core dependency but was killed by SIGKILL compiling unchanged asupersync 0.5.0, before
the changed pack/daemon/projection targets. These ten regressions remain unexecuted.

The adopted concurrent canonical-history implementation received a separate native check:
cargo check -p fss-ledger --tests passed, and all 13 exact-head/historical receipt
regressions passed. Those results qualify that ledger target only, not this control change.

These records are durable bookkeeping, not canonical world history, device completion
proof, a restart resumption policy, or retry deduplication: the current bounded-control
IPC request has no stable idempotency key. Full backup/migration custody and operator
reconciliation remain separate work.

## Surviving catalog references fence stale retention plans — 2026-11-26

Eviction now revalidates direct root and metadata references under the catalog write
lock before any catalog tombstone, object tombstone, or index mutation. Only live roots
actually retiring in the same batch are exempted; absent or superseded IDs do not exempt
surviving publications. Duplicate retirement IDs, invalid digest algorithms, and conflicting
prior root-tombstone reasons also refuse before mutation. Catalog scans use 512-entry
pages, and existing unreferenced object-only retention remains supported.

Eight regression functions cover late root/metadata publications, supersession, whole-batch
refusal, references beyond the first catalog page, absent/duplicate IDs, prior tombstone
conflicts, joint retirement with exact replay, and object-only deletion.

**Verification boundary:** independent source review, pinned rustfmt, and changed-path
whitespace checks passed. A fresh single-job metadata-only check was killed by SIGKILL
in unchanged asupersync 0.5.0 before reaching this target; these eight regressions remain
unexecuted. This guard covers direct catalog references; hold authority and recursive
child reachability remain caller responsibilities. The daemon can already have committed
canonical retirement before a pack refusal, so staged cross-store recovery is still
required. No cross-store atomicity or broad retention qualification is claimed.

## Bounded historical forwarded receipt recovery — 2026-11-26

The native Merkle ledger now exposes read-only exact receipt proofs for retained historical
batches. A cached current-head proof performs no disk reads; older candidates must match
the immutable batch index and exact canonical bytes, then verify bounded epoch framing,
checksums, adjacent complete anchors, and every v2 history link through the owner's trusted
current head. The starting epoch's prior root is not accepted independently. Missing,
changed, corrupt, or incomplete history and unresolved append fences refuse without repair
or append. Public budgets and consumed-work receipts cover epoch probes, prefix records,
and cumulative reads, including repeated headers. Defaults are 16 epochs, 32,768 records,
and 128 MiB. The persisted ledger and forwarded-request formats are unchanged.

The production combiner serializes the proof with commit admission and requires the current
projection's v2 mode, sequence, state, history, and high-water digest to match the proof's
head. The daemon can therefore reconstruct an interrupted forwarded completion after
unrelated writes or a projection rebuild, return the original receipt, and durably replay
it without appending again. Already completed retries now also prove their original
history root. Copying a valid saved receipt from a different canonical history is refused
even when both histories contain the identical requested batch and authority state.
Only a fresh reservation permits dispatch; generation catch-up remains monotonic.

The new regression fixtures exercise historical receipts, rollover/checkpoint reopening,
work limits, history corruption, read-only failure, publication lag, later-write recovery
and restart, and identical-state history forks. The prior exact-head and unresolved
reservation contracts remain in place.

**Verification boundary:** the new source and fault fixtures received independent Rust/API,
history-authentication, bounded-work, and retry/publication reviews. Changed-path content
digests are verified. Native formatting, compilation, and execution of this increment remain
unverified because the local execution environment became unavailable; no successful
replacement native run was obtained. Earlier ledger test receipts and unchanged-dependency
SIGKILL failures do not qualify these new bytes. No release qualification or broad INV-007
closure is claimed.

Historical recovery requires the needed epochs to remain available within the caller's
budget, including when an old completion file exists. Archived/missing history, oversized
proof work, and legacy coalesced request identities remain unresolved. Receipt proof does
not assert current media retrievability or an external device/notification effect. The
reference backup formats remain separate from a complete daemon epoch/pack/retry backup
profile; arbitrary mixed-generation restore is not qualified by this change.

## Projection preparation and committed maintenance outcomes — 2026-11-26

Ordinary coalesced ingestion and exact forwarded batches now share one commit pipeline.
It validates projection payloads and anchor continuity, computes the successor snapshot,
and encodes the bounded WAL frame before canonical append. Projection writer ownership
is retained through publication. Missing or malformed payloads, already-poisoned read
ownership, and deterministic codec/size refusals therefore cannot poison canonical replay
history. The exact forwarding identity, custody checks, singleton queue, and exact-head
receipt recovery from concurrent main are preserved.

Once the WAL and new projection head are visible, optional snapshot creation or WAL
reset failure is a successful canonical/projection commit with a separate
`projection_snapshot_failure` diagnostic. Ledger `checkpoint_failure` remains independent;
both reach coalesced and daemon storage receipts. Genuine post-commit publication failure
retains the existing `CommittedProjectionFailed` receipt. Direct apply and scrub APIs
report `AppliedMaintenanceFailed` with the already-visible anchor so callers can repair
maintenance without reapplying a mutation.

Nine new regression functions cover checkpoint failure and reopen, snapshot repair and
continued writes, missing/malformed payload refusal, simultaneous maintenance failures,
public apply/scrub outcomes, projection-lag fencing before pack I/O, exact committed
receipt fanout, and exact forwarding plus head-receipt recovery. Two existing malformed
payload tests now require refusal before append rather than accepting unreplayable history.

**Verification boundary:** pinned rustfmt, changed-path whitespace checks, and independent
source/API review passed on the final integration. Native compilation and execution of
the changed projection/daemon code remain unverified: both a focused pack test build and
a metadata-only check were killed by SIGKILL in the shared unchanged `asupersync 0.5.0`
dependency before reaching the changed higher-level targets. No full qualification or
broad INV-007 completion is claimed.

The repository-wide layered manifest audit reports unrelated proof-file digest mismatches
and excluded/unknown paths in the base manifest. Changed-path SHA-256 entries are verified
separately; that global audit is not a passing release gate.

## Verified direct-root and metadata custody before publication — 2026-11-26

Single-root, batch, graph, and superseding-root publication now verify the descriptor's
direct root bytes and optional metadata bytes through the bounded, tombstone-aware
CRC/SHA-256 reader before catalog visibility. A derived index entry alone no longer
establishes custody. Missing, corrupted, oversized, or permanently deleted bytes refuse
publication; a failed supersession leaves the previous root live and a failed batch
publishes none of its roots.

Publication retains a reader epoch through catalog mutation, preventing compaction
from unlinking verified packs. The existing catalog ownership barrier now also spans
eviction object-tombstone commitment. Format-specific graph owners still validate
recursive child closure and stale retention plans still require their existing
shared-reference revalidation; this change does not claim full graph qualification.

Seven new regression functions cover all four publication APIs, missing attached
metadata, corruption after ingest, tombstoned bytes reinserted into the index, batch
atomicity and reopen, staged graph retry and reopen, identical root/metadata references,
and configured read bounds.

**Verification boundary:** source review, pinned rustfmt, and whitespace checks passed.
Both the focused native test build and a metadata-only Cargo check were killed by
SIGKILL while compiling the unchanged `asupersync 0.5.0` dependency, before the pack
test target could compile or execute. The seven regressions remain unexecuted.
This is partial implementation evidence for FSS-018 / INV-011 / XFER-INV-004, not
a closed requirement, retained qualification, or release claim.

## Fail-closed operation-registry admission — 2026-11-26

The operation resolver now structurally validates the supplied ContractBasis and
always uses the existing basis-aware operation-row selector. Unknown operation
registry digests and partially selected probe/hydration profiles can no longer
fall through to legacy operation semantics. Response validation repeats this
check after construction, closing the bypass through public mutable basis fields.

Four regressions exercise all fourteen operation names, unknown and partial
profiles, malformed producer/ontology/nightly identities, request/response/cognitive
constructors, post-construction mutation, and supported reference/probe/hydration
profiles. Complete reference-basis compatibility remains the responsibility of
the existing negotiation boundary; this change enforces operation-registry
admission and does not introduce a new protocol or registry generation.

**Native validation passed:** 85 tests across `contract_basis_admission_contract`,
`contract_basis_contract`, `agent_request_contract`, `agent_response_contract`,
and `agent_operation_contract` on Linux x86_64 using the pinned
`nightly-2026-08-31` toolchain, locked offline dependencies, and one build job.
Pinned rustfmt and changed-path whitespace checks passed. This is focused
component evidence, not a full qualification or multi-target DSR receipt.
This change addresses a concrete `fss-x4a.24.41` / FSS-241 admission gap;
it does not assert whole-requirement or release qualification.

## Exact-head forwarded receipt recovery — 2026-11-25

A retry now distinguishes a fresh durable reservation, a pending outcome, and a completed
receipt. Only a fresh reservation can dispatch. An identical pending retry can recover its
missing completion when the complete original batch is still the verified canonical head
and the projection has published the same sequence, state root, history root, and high-water
batch digest. The proof validates canonical structure and the body digest, matches the
committed batch index and full successor anchor, and refuses unresolved append fences.

Recovery performs no append or historical scan. It restores and syncs the same immutable
completion receipt, returning the original commit identity with `replayed: true`. Completion
races settle only after the existing record is verified byte-for-byte and synchronized;
corrupt, partial, conflicting, orphaned, and unsupported records remain intact and refused.
All acknowledged-generation cache updates are monotonic so a delayed older receipt cannot
lower a newer canonical object generation.

This is deliberately an exact-current-head path. Unrelated writes, including startup
coverage or ingest, can leave an older pending request unresolved. Legacy rewritten or
coalesced forwards are not guessed from object equality. General historical reconciliation
and backup-format coverage for retry records remain open. See
`docs/forwarded_request_recovery.md` for the exact recovery contract.

Three ledger regressions cover reopen and historical exclusion, changed body/identity/anchor
and noncanonical children, and pending-append fencing through native reconciliation. A
projection regression requires exact materialized publication without committing any
proposal. Daemon/store regressions cover missing receipt reconstruction after projection
rebuild, copied reservations with no canonical commit, historical pending requests, changed
request authority, immutable exact completion retries, and preservation of corrupt records.

**Native verification:** on the pinned nightly/Linux x86_64, all three new
`exact_head_receipt_contract` tests and all 13 `merkle_writer_recovery_contract` tests
passed against the final ledger source and the updated core from concurrent main
(`bfc12bf37612ac6a44dfdc37f3946f2cf9dc43a3`). The modified ledger library compiled successfully.

The higher-level native attempts were killed while compiling unchanged registry
dependencies (`syn 2.0.119`, then `asupersync 0.5.0`). A subsequent metadata-only targeted
check was also killed in `asupersync 0.5.0`, before projection/daemon source diagnostics.
Those feature tests and higher-level compilation remain unverified; no Clippy pass, full
qualification, or broad INV-007 closure is claimed. Pinned rustfmt and whitespace checks
passed on the final source and regression files. Independent review found and fixed the
generation-cache race described above. Changed-path manifest hashes are verified separately
from the repository-wide release gate.

```sh
cargo +nightly-2026-08-31 test --locked --offline -p fss-ledger --test exact_head_receipt_contract --test merkle_writer_recovery_contract
cargo +nightly-2026-08-31 test --locked --offline -p fss-projection-store --test exact_batch_combiner_contract
cargo +nightly-2026-08-31 test --locked --offline -p fss-daemon --test forwarded_delta_recovery_contract --test storage_retention_restart_contract
cargo +nightly-2026-08-31 test --locked --offline -p fss-daemon --lib storage::forward_requests::tests
```

## Exact canonical forwarding preserves caller authority — 2026-11-25

The production forwarder no longer extracts deltas and silently rebases them into a newly
named coalesced batch. It submits the original `EvidenceDeltaBatch`, preserving the complete
basis and successor anchors, batch ID, canonical digest, deltas, and declared child roots.
Each forwarded batch runs as an exclusive singleton wave in the existing bounded combiner.
Ordinary camera/pipeline proposals retain their existing group-commit behavior.

Before append, the sink verifies every declared child and every payload/witness reference
against retained pack bytes with a cumulative 64 MiB read budget. Native v2 ledger validation
then checks the original basis and computed successor under the same commit mutex. A stale
batch cannot succeed merely because its object IDs are disjoint from intervening writes.
A projection mismatch fences further forwarding.

The concurrent checkpoint-recovery change is preserved: an optional ledger checkpoint
failure still permits projection publication and returns its diagnostic; a projection
failure after canonical commit retains `CommittedProjectionFailed` and the original receipt.
Completed durable retries continue to replay before current-basis validation. Existing
forwarding fixtures now construct genuine v2 batches instead of incompatible v1 oracle roots.

Six combiner regressions and two additional daemon regressions cover exact batch identity
and extra closure members across reopen, forked basis and invented successor anchors,
missing payload/witness/child custody, a queued stale-basis race, checkpoint failure, and
the durable projection-failure fence.

**Verification boundary:** independent source/API review and guarded reconstruction against
concurrent main. The initial local forwarding files passed pinned rustfmt; subsequent
checkpoint integration and added tests were reviewed in source after executor loss.
Native compilation and tests remain unverified: the shared daemon build was killed in
unchanged `syn 2.0.119` before modified sources compiled. No Clippy or release qualification
pass is claimed.

```sh
cargo +nightly-2026-08-31 test --locked --offline -p fss-projection-store --test exact_batch_combiner_contract
cargo +nightly-2026-08-31 test --locked --offline -p fss-projection-store --test concurrency_and_combiner
cargo +nightly-2026-08-31 test --locked --offline -p fss-daemon --test forwarded_delta_recovery_contract
```

## Incident retention follows verified source footage — 2026-11-25

Corroborated events now pin every retained GOP that overlaps their host-time interval on
each contributing sensor. Delayed events and events spanning multiple GOPs no longer bind
to whichever footage happened to arrive most recently. Explicit capsule citations must
resolve to verified media roots or verified frame bytes inside that interval; missing or
unrelated source custody refuses the event/hold commit.

The writer publishes contributing partial GOP buffers before committing the event and
its canonical holds under the retention gate. Cancellation is checked before source
publication. Recovered canonical import intervals survive restart and projection rebuild.
Source verification is bounded to 256 roots and a cumulative 256 MiB read budget.

Four regressions cover delayed multi-GOP events followed by newer footage, retained holds
after projection rebuild and expiry, partial-buffer publication and revoked-authority
retry, missing intervals/capsules without ledger changes, and repeated payload bytes with
both outside-window and inside-window frame occurrences.

**Verification boundary:** independent source/API review; pinned rustfmt and whitespace
checks passed on the implementation and first three regressions before executor loss.
The fourth regression and concurrent-main integration were source-reviewed afterward.
The targeted daemon test attempt was killed while compiling unchanged dependency
`syn 2.0.119` (SIGKILL); modified daemon/projection code and these tests did not compile
or execute. A separate baseline `merkle_writer_recovery_contract` run passed all 13 tests;
that does not qualify this feature. Native feature tests, Clippy and full qualification
remain outstanding.

```sh
cargo +nightly-2026-08-31 test --locked --offline -p fss-daemon --test storage_retention_restart_contract
```

## Exact approved notification payloads and durable dispatch — 2026-11-25

Real `fss notify dispatch` now requires exactly one durable destination:
`--effects-journal` or `--root`. Missing custody is refused before credentials
are read. The CLI obtains a nonblocking exclusive lock on the actual journal
file before recovery, opens it without truncation and retains ownership through
delivery and journal finalization. Recovery, verification, append and
reconciliation all use that same locked handle, including under mandatory
platform locks. Cooperating CLI processes using hard-link aliases contend on
the same file. This does not serialize unrelated raw journal
writers or create global exactly-once delivery across separate journals.

Notification effect-request v2 binds every event metadata field as well as the
existing operation, idempotency, event references, route and visual-receipt
commitments. CLI approval v2 additionally binds the complete request digest,
principal and original timeout. Preview exposes the request digest. A Prepared
retry must retain its original complete intent and approval precondition.
Historical v1 journal bytes remain immutable and are refused under v2; the old
digest domains remain registered as retired identities. Obligation IDs derive
from the complete operation-ID hash rather than a lossy replacement or shared
fallback.

The existing request owner's live cancellation probe reaches precommit,
credential and transport boundaries. Cancellation before commitment preserves
Prepared custody. Cancellation after request bytes were sent remains
Indeterminate across reopen and cannot authorize a resend. Cancellation is
cooperative; an in-progress blocking OS/DNS/TLS call still relies on its
existing deadline bounds.

Four new regression tests and an extended real TLS/HMAC CLI contract cover
metadata substitutions and omission, historical v1 refusal, principal/timeout
approval changes, exact Prepared retry authority, precommit cancellation,
post-write uncertainty across reopen, and independent-process lock contention
through a hard-link alias with byte-identical journal preservation.

**Native ledger validation passed:** all three new `exclusive_journal_contract`
tests on Linux x86_64, covering same-handle recovery/read/append, independent
hard-link contention, protection of an owner's incomplete append from competing
truncation, and byte preservation/lease release after failed recovery. This
compiled the modified ledger and its core dependency. The exclusive durable
effect constructor admits Reject-only recovery; existing repair APIs retain
their prior behavior.

Pinned rustfmt and whitespace checks passed for all 11 Rust files, and
independent source/API review found no blocker. Focused native notification
tests were attempted, but the host killed compilation of the unchanged registry
dependency `asupersync 0.5.0` before these tests compiled or executed. No notification native pass, Clippy pass, full qualification or
release readiness is claimed. Re-run on a host with sufficient resources:

```sh
cargo +nightly-2026-08-31 test --locked --offline -p fss-ledger --test exclusive_journal_contract
cargo +nightly-2026-08-31 test --locked --offline -p fss-reference --test notify_tls_relays_contract
cargo +nightly-2026-08-31 test --locked --offline -p fss-cli --test vault_notify_archive_cli_e2e fss_notify_cli_
```

The repository-wide layered manifest audit reports 13 pre-existing proof/transcript
hash mismatches and excluded or missing generated-state entries. Those proof
bytes and the base manifest were confirmed unchanged from baseline `377e4374`.
Changed-path integrity rows are verified separately; no full manifest-audit
pass is claimed.

## Accepted-control ownership through failed ticks and shutdown — 2026-11-25

The daemon now pops accepted controls one at a time within a fixed per-tick allowance.
A failing command cannot discard the unstarted queue tail. A command that begins and
errors is retained as indeterminate, admission closes, and caller-driven tick retries
cannot blindly execute it again. Deferred TriggerScrub IDs remain owned until maintenance
begins, so an earlier source/perception failure cannot silently lose them.

Shutdown explicitly cancels commands whose subsystem execution never began. A separate
control-disposition child receipt binds those IDs and indeterminate IDs to the unchanged
shutdown v1 receipt. Its verifier checks strict ordering, uniqueness, disjoint dispositions
and the parent/digest binding. JSON states durable:false and requires reconciliation for
indeterminate work. Dispatch of other controls is not treated as semantic completion.

Successful cleanup after a failed tick retains the control child receipt alongside the
original error; failed cleanup retains both disposition lists and its independent error.
The existing RunAndShutdown behavior from concurrent main remains intact. Search-reviewed
shutdown JSON consumers select named fields; the legacy shutdown digest encoding is unchanged.

Five focused tests cover partial stop effects and queue-tail preservation, requested
shutdown, real GOP publication conflicts, cleanup receipts, and canonical/tamper vectors.
The child digest vector was independently computed; that calculation is not a native
execution result for the Rust tests.

**Verification boundary:** guarded source reconstruction and source/API review. The execution
environment is unavailable, so Rust compilation, native tests, rustfmt, Clippy and repository
qualification remain unverified. These process-local dispositions do not provide durable
queued-command crash recovery, and the broader runtime/effect invariant remains open.

```sh
cargo +nightly-2026-08-31 test --locked --offline -p fss-daemon --lib supervisor::failure_tests
cargo +nightly-2026-08-31 test --locked --offline -p fss-daemon --test camera_readiness_contract
```

## Durable forwarded-request identity and retry receipts — 2026-11-25

Forwarded canonical batches now bind their idempotency key to the exact batch, approval
and normalized authenticated request context. Concurrent identical requests have one
dispatch owner; changed bytes or authority under an existing key are refused. Storage I/O
runs outside the shared replay-cache mutex, and cancellation after verified commit retains
the committed response. Non-durable writer implementations cannot silently evict uncertainty.

The production writer syncs an immutable reservation before dispatch and a bounded,
checksummed completion receipt after verified ledger/projection publication. Exact completed
retries replay their original sequence and roots after storage reopen; production cache
eviction retains on-disk identity. The backend independently binds actual batch bytes and
rejects saved receipts ahead of or inconsistent with the current head. A pending or corrupt
record requires reconciliation and is never automatically redispatched.

Twenty-four test functions cover handler races/cancellation, context binding, persistent
record corruption and lifecycle, concurrent reservation, more than 1024 retained identities,
and real StorageEngine handles/reopen with missing or mismatched completion records.
See docs/forwarded_request_recovery.md for the persisted cut and recovery assumptions.

**Verification boundary:** independent source review and guarded source reconstruction;
no Rust compilation, native test execution, rustfmt, Clippy or full qualification for these
bytes because the execution environment became unavailable. Pending-request resolution has
no operator command yet; existing backup formats do not capture these retry records, and
arbitrary mixed-generation restores are not certified. Durable queued-control lifecycle
remains separate. This advances fss-x4a.30.1.7 / INV-007 without closing that broad invariant.

```sh
cargo +nightly-2026-08-31 test --locked --offline -p fss-daemon --lib control::forwarding::tests
cargo +nightly-2026-08-31 test --locked --offline -p fss-daemon --lib storage::forward_requests::tests
cargo +nightly-2026-08-31 test --locked --offline -p fss-daemon --test forwarded_delta_recovery_contract
```

## Exclusive epoch writers and recoverable append outcomes — 2026-11-25

Writable v2 ledger opens now acquire an OS lock before recovery. A competing handle
cannot recover or truncate another writer's active tail. Failed body/trailer writes or
syncs retain the exact candidate and fence new appends, checkpoints and migrations.
Reconciliation compares the bounded observed suffix against that candidate, durably adopts
an exact complete record, or quarantines a proven incomplete prefix before authorized
truncation. Changed bytes and failed reconciliation preserve the fence.

A periodic checkpoint failure after commit now carries the durable CommitReceipt rather
than implying rollback. MerkleEpochStorage retains duplicate identity and exposes an
authority- and cancellation-checked force_checkpoint repair on the same handle. The
direct pack/ledger/projection combiner still propagates checkpoint failure before applying
the projection; durable canonical evidence may therefore require projection replay.

Thirteen focused test functions (including the child-process helper) cover writer exclusion,
append/reconciliation failure phases, exact quarantine, corruption refusal, rollover,
handle loss, adapter authority, and committed-checkpoint repair. Existing epoch reopen
tests were reviewed for handle lifetime compatibility. See docs/epoch_append_recovery.md.

**Verification boundary:** source/API review only for these changed bytes. The pinned-nightly
native attempt was killed by SIGKILL while compiling unchanged fss-core, before the changed
ledger tests executed; the execution environment then became unavailable. Rust compilation,
test execution, rustfmt, Clippy and repository qualification are not claimed. No wire format
or dependency changes were introduced, and the broader crash/retry invariant remains open.

```sh
cargo +nightly-2026-08-31 test --locked --offline -p fss-ledger --test merkle_writer_recovery_contract -- --test-threads=1
```

## AveragePool partial-window padding and executor replay — 2026-11-25

The existing ceil-mode importer now also admits `count_include_pad=1` when a
partial final window requires execution padding beyond the caller's declared
pads. It retains original pads separately from execution pads: the mean counts
real samples and original declared padding, while excluding positions introduced
only to execute the partial window. Existing ceil geometry, trailing-anchor
discard and floor-mode graph/weight behavior are preserved.

This divisor-clipping rule is explicitly pinned to the ONNX v1.23.2 reference
implementation in `docs/onnx_import.md`; it is not a claim of equivalence with
every upstream evaluator or mutable ONNX main. The native arithmetic remains
row-major F32 accumulation followed by division, using existing Conv2d and Div
operators.

**Native validation passed on Linux x86_64:** all 22 tests in
`onnx_pooling_execution` and all three new `averagepool_ceil` tests in
`onnx_attention_execution`. The coordinate sweep covers 204 profiles across
both padding-count modes. The new harness executes both production executors
and canonical artifact replay for opsets 13/17/18, NCW/NCHW, partial windows,
wide strides, composed pooling/global-context/dense-head graphs, allocation/work
limits and cancellation. Scoped pinned rustfmt and whitespace checks also passed.

```sh
cargo +nightly-2026-08-31 test --locked --offline -p fss-model-ir --test onnx_pooling_execution
cargo +nightly-2026-08-31 test --locked --offline -p fss-model-ir --test onnx_attention_execution averagepool_ceil
```

These 25 selected native passes advance FSS-139 / `fss-x4a.14.10`. They do not
qualify the asynchronous reference, daemon or CLI changes, a trained detector,
the full model suite or the release matrix.

## Long-running AVC and bounded HTTP acquisition — 2026-11-25

The daemon now extends each generation's 32-bit, 90 kHz RTP presentation clock
across wraparound while preserving legitimate B-picture presentation reordering.
Clock state advances only after successful source/picture admission. An exact
half-cycle timestamp difference or a receive gap too long to select a unique
epoch refuses the generation instead of silently inventing continuity.

HTTP acquisition now asks the socket for at most the bytes its bounded buffer
can retain. A full buffer leaves unread bytes in the socket until extraction
makes room. Both complete and incomplete response headers obey the same 16 KiB
bound, and interrupted reads consume the existing bounded per-tick allowance.

Six regression tests cover real reordered AVC fixtures across both directions
of timestamp wrap, exact retained-source digests and independent pixel replay,
ambiguous epoch refusal and fresh generations, retained HTTP tails, every
split position of consecutive JPEG frames, complete-header limits and repeated
interruption. Existing JPEG marker parsing is unchanged.

**Component validation passed:** an isolated native Rust harness ran all eight
AVC decoder tests, including both new timestamp regressions, against the exact
production decoder blob `8f53780ae46c8f1fa928d570e0971c0fcfd0e5fb` and test bodies
from `bca8bd1623e3f9ac297046ff5a5dc9dc95336e0c`. It used the real local
`fss-core`, `fss-packet` and `fss-codec-h264` crates and original binary fixtures.
Only the separate `mod network;` test wiring was omitted. No production code,
test bodies or dependency behavior was replaced. This does not qualify HTTP,
daemon network loopback, supervisor integration or the complete daemon target.

Pinned `nightly-2026-08-31` rustfmt and `git diff --check` passed; independent
source/API review found no blocker. Full native acquisition tests were
attempted, but compilation of the registry dependency
`asupersync 0.5.0` was killed by the host before daemon compilation or test
execution. A serial metadata-only storage check hit the same external build
failure. These are unresolved validation limits, not passing tests. The earlier
deletion-history tests also remain unexecuted. Re-run on a host with sufficient
memory:

```sh
cargo +nightly-2026-08-31 test --locked --offline -p fss-daemon --lib sensor_network:: -- --test-threads=1
cargo +nightly-2026-08-31 test --locked --offline -p fss-pack --test tombstone_recovery_contract --test retention_compaction_contract -- --test-threads=1
```

No physical-camera, full qualification or release-matrix pass is claimed.

## Daemon failure-path source draining — 2026-11-25

A failed supervision tick now executes the same request, drain and finalization
path as a requested shutdown. Control admission closes before draining while
storage authority remains live for retained ring frames and pending GOPs.
Previously the early error return could abandon already admitted source data
and skip explicit resource cleanup.

The original typed runtime error is returned unchanged when cleanup succeeds.
If cleanup also fails, `DaemonError::RunAndShutdown` retains both typed errors;
the original failure remains the stable machine error identity and standard
error source. Cleanup continues through the existing resource finalization
sequence rather than stopping at the first drain error.

Two regression contracts induce a real perception failure by corrupting only
derived pixels while retaining twelve original encoded payloads. They check
that source data already committed, buffered in the current GOP and retained
in the ingest ring is drained exactly, camera sessions close, and the IPC
socket disappears. A separate final-GOP catalog conflict verifies that both
failures remain inspectable and the conflicting publication is preserved.

**Verification boundary:** independent source/API review, pinned Rust
formatting and whitespace checks passed. The focused native test attempt was
killed by SIGKILL while compiling unchanged `fss-core` with `test-support`,
before the changed daemon target or these tests executed. The execution host
then disconnected. No daemon compile/test pass, Clippy pass, full qualification
or release readiness is claimed. This advances the source-preserving failure
boundary in `fss-x4a.27.2` / GOAL-008; the broader runtime qualification remains
open.

```sh
cargo +nightly-2026-08-31 test --locked --offline -j1 -p fss-daemon --test camera_readiness_contract failed_supervision -- --test-threads=1
```

## ONNX ceiling-mode average pooling — 2026-11-25

The first-party ONNX importer now admits `AveragePool ceil_mode=1` for static
NCW and NCHW inputs with explicit padding. Partial final windows average only
their real samples, final anchors wholly beyond the input are removed, and
generated padding extends only the trailing edge. Existing native Conv2d and
Div operators implement the result; no operator, dependency, model wire format,
or execution framework was added. Floor-mode graph bytes and weight payload
bits remain unchanged for equivalent windows, while artifact metadata retains
the exact identity of each original ONNX source.

The original profile admitted include-padding ceil windows only when they fit
within explicit padding. The later partial-window section above supersedes
that restriction with a release-pinned divisor contract. Automatic padding with
ceil sizing and later-schema dilations remain unsupported. Every admitted
window has a positive real-sample divisor and remains subject to existing
parameter, tensor, work and cancellation limits. The exact profile and examples
are documented in `docs/onnx_import.md`.

**Native validation passed:** all 22 tests in the pinned nightly's
`onnx_pooling_execution` target passed on Linux x86_64, including seven new ceil
tests, 102 coordinate profiles, hand-computed partial means, NCW batch/channel
preservation, F32 subnormals and intermediate overflow, graph reload, padding
refusals, exact resource limits and cancellation checkpoints. Pinned Rust
formatting and whitespace checks passed. This bounded native importer result
does not establish trained detector quality, full workspace qualification, or
release readiness. FSS-139 / `fss-x4a.14.10` remains open.

```sh
cargo +nightly-2026-08-31 test --locked --offline -j1 -p fss-model-ir --test onnx_pooling_execution
```

## Deletion-history corruption recovery — 2026-11-25

Pack storage now refuses to open a deletion journal containing a complete record
with invalid magic, version, flags, or CRC32C. Positional-read failures propagate
without truncating the journal. Previously these failures could discard the
corrupt record and every subsequent deletion; rebuilding the content index could
then make logically deleted source bytes readable again.

Only an incomplete trailing record remains eligible for automatic truncation.
Valid records retain their first deletion reason, and retrying an interrupted
append resumes at the verified boundary. The durable FSTD v1 record format and
successful-read semantics are unchanged. A corrupt complete record requires
explicit repair from verified evidence rather than silent recovery.

Four native regression tests cover 18 complete-record corruptions, all 75
incomplete-tail lengths with append/reopen and duplicate-reason checks, corruption
followed by an incomplete tail, and a real PackStore reopen that must refuse
instead of resurrecting source bytes. This addresses the deletion-preservation
boundary in INV-025 / `fss-x4a.30.1.25`; the broader invariant remains open.

**Verification boundary:** source/API review and changed-content consistency
checks were performed through the GitHub connector. Native tests, rustfmt,
Clippy, and full local qualification have not run for these changes because the
execution host became unavailable during exact pinned-toolchain provisioning.
No prior receipt qualifies these bytes.

Reproduce when a native execution host is available:

```sh
cargo +nightly-2026-08-31 test --locked --offline -p fss-pack --test tombstone_recovery_contract -- --test-threads=1
cargo +nightly-2026-08-31 test --locked --offline -p fss-pack --test retention_compaction_contract -- --test-threads=1
```

## Daemon follow continuity and dashboard delivery — 2026-11-25

The bounded live summary bus now carries its replay floor and local bus
sequence under the same mutex as its retained events. A cursor older than
the startup ledger head or evicted history returns `CursorStale`; an attached
subscriber that falls behind the retained bus also receives that terminal
reason. Batches copy only the remaining requested allowance. A batch boundary
that would strand a retained same-commit or earlier-commit notification
requires resnapshotting instead of advertising a clean continuation.
Publication/eviction during socket writes is checked again before a terminal
response. The atomic live head never decreases when an older supervisor
snapshot arrives, and summary publication inserts the row before advancing
that head.

The dashboard consumes the terminal frame even after its one-shot event
target is met and reports incomplete history explicitly. Its continuous
watcher requests bounded batches of 64, advances its cursor only from events
it has consumed, and renders each arriving event without issuing another RPC
on the borrowed subscription. It refreshes live status after consuming the
terminal frame. This keeps the existing 450 ms subscription window, including
multiple notifications published within one supervisor tick, while avoiding
a full-window delay before SSE rendering.

Fourteen delta-history regressions cover startup, exclusive replay floors,
bounded retention, lag, reordered commits, same-commit truncation, terminal
revalidation, sequence exhaustion, and the actual UDS handler/client path.
A dashboard subprocess contract covers an event followed by a stale terminal
frame at the exact one-shot event target. Existing multi-notification and SSE
contracts remain relevant regression gates.

**Verification boundary:** independent source/API review and pinned nightly
Rust formatting with the repository configuration passed for the changed
files. The focused native daemon test build and metadata checks were killed by
SIGKILL while compiling the locked `asupersync 0.5.0` dependency, before the
changed crate or any tests executed. Retrying with one Cargo job, one rustc
frontend/backend thread, and debug information disabled did not complete.
All ten distinct changed Rust files passed the pinned formatter, and
`git diff --check` passed. No new native test pass, native compile pass,
Clippy pass, full qualification, or release readiness is claimed.

Focused reproduction commands after dependency compilation is available:

```sh
cargo +nightly-2026-08-31 test --locked --offline -p fss-daemon --lib control::delta_log::tests -- --test-threads=1
cargo +nightly-2026-08-31 test --locked --offline -p fss-cli --test dashboard_live_contract -- --test-threads=1
cargo +nightly-2026-08-31 test --locked --offline -p fss-daemon --test real_network_and_control_e2e -- --test-threads=1
```

The IPC v1 wire format is unchanged. Its commit-only cursor still cannot
identify a daemon lifetime or resume future same/earlier-commit notifications
published after a clean terminal boundary. This change detects retained
history loss and known ambiguous batch boundaries; generation-bound durable
continuation remains open. The broader work tracked by `fss-x4a.24.8`,
`fss-x4a.24.9`, and `fss-x4a.28.34` is not declared complete.

## Daemon control admission — 2026-11-25

The local daemon now validates every bounded control's existing canonical
approval digest against the exact deployment, operation, and target before
queueing it. Camera-scoped requests require a known target; deployment-wide
manifest reload and scrub requests reject camera targets, with matching
CLI/MCP preview validation. Targeted and deployment-wide detector probes retain
their existing scopes. Graceful daemon shutdown keeps its separate root-bound
approval.

The supervisor control queue is capped at 1,024 commands. Capacity pressure
refuses new admission without evicting acknowledged work, a poisoned queue
cannot report success, and cancellation is rechecked at admission. Shutdown
and queue admission use the same existing mutex so a command cannot enter the
queue after shutdown has acquired that admission boundary. Correct shutdown
remains available when the queue is full or poisoned.

Regression coverage was added for mismatched deployment/operation/target
approvals, valid controls, malformed and unknown targets, cancellation,
capacity/FIFO preservation, queue poison, shutdown approval separation, and
frontend scope validation. Real owner-only Unix-socket contracts exercise the
actual daemon handler and client together.

**Verification boundary:** independent source and API review completed. All
five changed Rust files passed the pinned nightly's formatter. The initial
locked/offline IPC test attempt exited before compilation because `aes 0.9.4`
was absent from the cache. The execution environment then disconnected during
exact dependency provisioning. After recovery, native test provisioning
resumed; the new tests, Clippy, and full local qualification have **not passed
or been claimed** for this commit. Prior retained receipts do not qualify
these new bytes.

Focused reproduction commands:

```sh
cargo +nightly-2026-08-31 test --locked --offline -p fss-daemon --lib control::tests -- --test-threads=1
cargo +nightly-2026-08-31 test --locked --offline -p fss-daemon --test control_admission_contract -- --test-threads=1
cargo +nightly-2026-08-31 test --locked --offline -p fss-cli control_tests -- --test-threads=1
```

This repairs the admission boundary associated with `fss-x4a.31.3.8`,
`fss-x4a.31.4.2`, and open invariant bead `fss-x4a.30.1.7`. It does not
establish durable control-command idempotency, completion across crashes, or
terminal disposition of commands already queued when shutdown begins. Those
broader contracts remain open.

## Massive-scale overhaul (`fss-x4a.31`) local qualification — 2026-11-24

All 5 overhaul tracks (Tracks A–E; 33 actionable beads under master epic `fss-x4a.31`) are implemented in pure Rust 2024 (`#![forbid(unsafe_code)]`, zero `serde`, zero Tokio, zero unbounded channels, zero detached threads in production `src/`) and verified locally on `darwin-arm64` (`nightly-2026-08-31`):

- **Track A — Massive-Scale Storage, MVCC, Packfiles, AEAD Cloud Archive & Crash Recovery (`fss-x4a.31.1`, A1–A9):**
  - Replaced whole-ledger replay and one-file-per-frame spools with chunked content-addressed packfiles (`fss-pack`, 64 MiB immutable packs + O(1) mmap/offset index), MVCC projection store (`fss-projection-store`) with Merkle ledger epoch chaining (`fss-ledger`), streaming retention/compaction + background scrubber with legal-hold preservation, incremental v1→v2 migration, client-side RFC 8439 ChaCha20-Poly1305 AEAD envelope encryption + cryptographic erasure + SigV4 S3/R2/B2 multipart upload/restore, and segmented/checkpointed agent & effect stores.
  - **`QL-SCALE-001` (`scripts/lanes/scale_benchmark.sh`):** Retained proof at `target/test-logs/scale-benchmark/scale_benchmark_report.json` — **100 cameras / 1,000,000 commits** at **31,023.6 commits/s**, `orient` p99 **< 1 ms**, `query` p99 **4 µs**, **56 real OS `SIGKILL` crash-cuts** recovered with **0 data loss, 0 partial roots, 0 orphans** (10/10 SLO gates PASS).
- **Track B — Native macOS Apple Silicon Unblock, Cross-Platform Parity & Zero-Warning Hygiene (`fss-x4a.31.2`, B1–B4):**
  - Eliminated Linux-only `/proc/self/fd` and non-portable lock/path/socket assumptions across `fss-object`, `fss-reference`, `fss-cli`, and test harnesses (`O_NONBLOCK` BSD `accept()` inheritance and `/var -> /private/var` canonicalization).
  - Full workspace `cargo clippy --locked --offline --workspace --all-targets -- -D warnings` passes with **0 warnings, 0 errors** across all 27 crates (preserving strict production `deny(unwrap_used, expect_used, panic)` with test-only exemptions in `clippy.toml`).
  - **`QL-MACOS-001` (`scripts/lanes/macos_parity.sh`):** **7/7 checks PASS** on `Darwin/arm64` (retained proof at `target/test-logs/macos-parity/macos_parity_report.json`).
- **Track C — Always-On Asupersync Daemon, Multi-Vendor Camera Interop & ML Pipeline (`fss-x4a.31.3`, C0–C8):**
  - Pure-Rust `fss-daemon` + `fss-ipc` UDS/NDJSON runtime supervising multi-camera ingest (Wyze direct RTSP & TUTK zero-orphan unification, native 4MP UniFi G4 H.264/HEVC, ONVIF/Tapo, unified mDNS/SSDP/WS-Discovery), vault-backed camera credential resolution (`fss-daemon` / `fss site run --vault-dir --passphrase-file` with `0600` passphrase-file enforcement, explicit argv secret refusal, and zero canary leaks), bounded YOLOX-Nano inference pool, OSD masking, live cross-camera clock-offset corroboration, and ring compaction.
  - Retained deterministic 540-tick soak proof at `target/test-logs/daemon-soak/deterministic_soak_receipt.json` (**451 verified batches**, **0 false OSD alerts**, **2 corroborated events**, **2 held closures preserved**, `active_tasks=0`, `leaked_obligations=0`).
- **Track D — Multimodal H2/H3 Visual Hydration, Operational MCP, Pure-Rust TLS 1.3 Relays & OS Keychain (`fss-x4a.31.4`, D1–D5):**
  - Privacy-masked H2/H3 visual hydration (owner mask rectangles verified pixel-by-pixel before JPEG encoding), dynamic `affordance:orient:plan` + operational `fss/1` MCP targets, pure-Rust RFC 8446 TLS 1.3 (`TLS_CHACHA20_POLY1305_SHA256`, X25519, Ed25519, strict X.509) HMAC webhooks + `ntfy`/`Pushover`/`SMTPS` relays with `DurableEffectJournal` idempotency, and `fss-vault` OS Keychain / Secret Service vault with zeroized secret handles.
  - The historical v1 report at `target/test-logs/mcp-14-ops/mcp_14_ops_e2e_report.json` cited 14 tools, 11 privacy checks, zero canary leaks across 617 surfaces, a four-agent/eight-camera exercise and warm `session_orient` p99 of 3.146 ms. The file alone cannot establish that all cases passed together. Use the [per-run evidence checks](#checking-a-14-operation-mcp-run) above.
- **Track E — Constitutional Policy, Asupersync Migration, Monolith Decomposition, Unified CLI & Live Cockpit (`fss-x4a.31.5`, E1–E6):**
  - Static guard `scripts/asupersync_concurrency_guard.py` enforces **0 Tokio, 0 unbounded channels, 0 detached threads** across all 2,062 production Rust files; 128-seed `LabRuntime` fault campaign passes **128/128 bit-identical replays** with 0 leaked obligations (`target/test-logs/asupersync-lab/fault_campaign.jsonl`).
  - Isomorphically decomposed oversized monolith files, shipped unified `fss <domain> <verb>` CLI grammar (14 domains / 57 verbs, including wired `vault`, `notify`, and `archive` packfile/S3/crypto-erase domains), built real read-only Live Operator Cockpit (`fss-dashboard --live` via UDS + loopback HTTP/SSE + headless TUI + MVCC fallback with post-checkpoint WAL replay), unified `fss-daemon` v2 layout with lock-free read-only `fss doctor` / `fss orient`, replaced stubbed network/IPC daemon paths with real persistent RTSP/HTTP-MJPEG decode and real `SnapshotCamera`/`ReloadManifest`/`ProbeDetect` execution, regenerated honest `website/public/watch/intrusion/native.json` and `website/public/capabilities.json` (`scripts/verify_website_showcase.py` PASS), and synchronized `fss capabilities --json` with retained local proof bundles.
- **Explicitly remaining open / not claimed:** `h265_main10_rext`, `h264_interlaced_or_non_420`, `rtp_over_udp`, `uvc_acquisition`, `real_footage_quality_evaluation`, `agent_protocol_transport`, `mcp_remote_authenticated_transport`, `property_reconstruction`, full multi-target DSR release matrix (`QL-LINUX-001` / `QL-WINDOWS-001` / `QL-RELEASE-001`), and live multi-vendor physical camera field calibration.

## Native AVC random-access and picture recovery — 2026-11-24

The production decoder now honors an IDR picture's instruction to discard
waiting prior pictures. IDRs that request normal draining preserve display order;
pictures already released to the output queue remain available in either case.
Every rejected NAL now discards an incomplete picture and requires a fresh IDR,
including size, header, parameter-set and unsupported-partition failures that
previously bypassed slice recovery. Multi-slice pictures pin the complete admitted
PPS identity and content, so parameter replacement cannot silently change their
reconstruction. Identical repeats, unrelated parameter sets and valid PPS changes
between complete pictures remain admitted.

**Native validation passed:** all 186 tests in `cargo +nightly-2026-08-31 test
--locked --offline -p fss-codec-h264 --all-targets -- --test-threads=1`, including
the existing decoded-pixel conformance fixtures and seven new real-NAL contracts.
Before the fix, those new contracts produced five failures and two valid-stream
passes. They now cover both IDR output choices, already queued output, nine
rejected-input branches, partial-picture quarantine, recovery and PPS changes.
The package doctest invocation also passed (zero doctests). Scoped formatting,
whitespace and independent source review passed. These results validate the bounded
native decoder changes; full asynchronous reference and release qualification
remain unestablished, and FSS-124 remains open.

## Native selection without full-input copies — 2026-11-24

Scalar Slice and Transpose now read selected F32 samples directly from the
original validated tensor storage, using its actual element strides and byte
offset. Previously each selection first materialized every logical input sample
into a temporary vector. Removing that copy avoids repeated full-input scans in
reverse Slice, Gather and Resize expansions while preserving exact sample bits,
output order, graph encodings, declared work/byte accounting and cancellation
stages. Zero-stride broadcast views and noncontiguous subviews remain supported.
The previous 256 MiB logical-input ceiling remains enforced; Concat is unchanged.

**Native validation:** all 28 unfiltered `onnx_structure_execution` tests passed,
including three new production-executor tests for strided/offset/broadcast/scalar
views, signed-zero/subnormal/infinity/NaN bits, exact execution budgets, logical
input overflow refusal and cancellation drain. The six reverse-Slice regressions
and existing detector-head fixture also passed against the changed executor.
Reproduce with `cargo +nightly-2026-08-31 test --locked --offline -p fss-model-ir
--test onnx_structure_execution -- --test-threads=1`.

The same changed executor also passed all 142 `onnx_attention_execution` tests
(with one existing release-mode profiling experiment ignored) and all 18 scoped
`onnx_pad_execution` tests. The latter exercise both production executors and
canonical Model IR / Safetensors reload; 28 embedded module tests are filtered
there, with those modules exercised by the other targets. All three commands
completed with exit zero under the pinned toolchain and locked/offline
dependencies. The optional standalone Resize suite was not run.

Scoped pinned formatting, whitespace checks and independent source/bounds review
passed. This does not establish full asynchronous reference or release
qualification. FSS-139 / `fss-x4a.14.10` remains open, with one progress comment
linking the completed importer commits and their bounded validation.

## Native ONNX reverse slicing — 2026-11-24

The static F32 importer now executes negative-step `Slice`, including mixed
positive/negative strides, multiple or negative axes, clamped extreme endpoints
and an `i64::MIN` step. Forward preselection plus bounded native Slice/Concat
reversal preserves exact source sample bits without generated weights or new
operators. The complete expansion is admitted before helper allocation; empty
runtime results, zero steps and over-budget expansions retain explicit refusals.
Previously admitted positive-only Slice graph bytes and work charges are unchanged.

**Native validation passed:** all 23 scoped `onnx_structure_execution` tests
on pinned `nightly-2026-08-31`, with `--locked --offline`. Six new feature tests
cover literal mixed-axis selections, exact runtime bits and canonical reload
through ranks one to eight, an independent 1,620-case endpoint/stride oracle,
exact node/tensor/parameter/work limits, all import cancellation checkpoints and
helper collisions. Existing structure and detector-head fixture tests also pass.
Reproduce with `cargo +nightly-2026-08-31 test --locked --offline -p fss-model-ir
--test onnx_structure_execution -- --test-threads=1 --skip scalar_executor::`.
The two included scalar-module tests are filtered; the 23 feature tests invoke
the production scalar executor. Scoped pinned formatting and independent review
passed.

A broader `fss-model-ir --lib` test attempt was interrupted by rustc SIGKILL while
building its test binary; it produced no completed test result. Full asynchronous
reference and release qualification were not established. The earlier clean
`fss-core --lib` baseline passed 220 tests; that baseline is not changed-code
qualification. FSS-139 / `fss-x4a.14.10` remains open. See
[static controls](docs/onnx_import.md#static-tensor-controls-and-detector-heads).

## Native ONNX edge and reflection padding — 2026-11-24

Static F32 models can now import `Pad` modes `edge` and `reflect` under the
existing opset 13/17/18 profiles. Negative pads crop first. Edge repeats retained
boundary samples with logarithmic graph growth; reflection mirrors neighboring
samples without repeating the endpoint. Each positive reflection pad must be
smaller than its cropped axis. Existing rank-one-through-four and nonempty
tensor bounds remain explicit. These paths reuse native Slice/Concat/Reshape,
generate no border weights, and preserve runtime sample bits. Constant padding
retains its previous graph bytes; no opcode, dependency or Model IR version changes.

**Native validation passed:** all 18 scoped `onnx_pad_execution` tests on pinned
`nightly-2026-08-31`, using `--locked --offline`. The tests execute both unchanged
production scalar and optimized kernels and the actual canonical Model IR /
Safetensors reload path. Coverage includes opsets 13/17/18, ranks one through four,
mixed cropping/padding, literal and independent coordinate oracles, signed zero,
subnormals, infinities and NaN payloads, large non-power-of-two edge repetition,
Pad-to-Conv composition, exact node/tensor/byte/work bounds, helper collisions and
every import cancellation checkpoint. Four constant-mode graph digests captured
from the original implementation still match. Scoped pinned formatting and
independent source review passed.

Reproduce with `cargo +nightly-2026-08-31 test --locked --offline -p fss-model-ir
--test onnx_pad_execution -- --test-threads=1 --skip scalar_executor::
--skip optimized_executor::`. The 25 embedded module tests are filtered by this
command; the 18 feature tests themselves invoke both production executors.
This establishes the bounded importer feature, not full asynchronous reference
qualification, trained detector accuracy or release qualification. FSS-139 /
`fss-x4a.14.10` remains open. See [the importer profile](docs/onnx_import.md#static-padding-and-cropping).

## Health-screened short sampled dwell — 2026-11-23

Short `fss-event watch --dwell-for-ns ... --dwell-max-gap-ns ...` now accepts
`--sensor-health conservative-v1` and `conservative-optical-v1`, including exact
optical thresholds, through both mutable analysis/publication and immutable previews
beside an active writer. Rerun and approval commands retain the selected policy.

The native `DwellReport::analyze_with_health` path uses the existing watch screen.
Degraded frames and dependent tracks cannot contribute to dwell; recovery requires
fresh background and tracking. Valid independent episodes outside degraded runs can
survive. Screened analysis identities and approvals bind the complete health summary
and exact policy. Published provenance retains those bytes and all screened source
capsules, including excluded observations. Publication rechecks original principal,
source custody and current privacy before staging, including on retries.
Unscreened `None` analysis/report bytes are preserved.

A clear screen does not certify sensor health, continuous occupancy, absence,
independent corroboration or alert authority. Optical screening remains unsupported
for streaming and long-dwell modes; existing conservative long-mode behavior is
unchanged.

**The eight native regressions, three process regressions and one active-writer
parity regression are authored but unexecuted; changed-code typechecking is not
established.** Reference-library Cargo checks lost the executor without a completed
native result. Pinned formatting, independent source/API review and whitespace
checks passed; they are not runtime or release qualification. FSS-078 /
`fss-x4a.15.3` remains open. See [the workflow](docs/observed_zone_dwell.md) and
[the session handoff](docs/SESSION_HANDOFF_2026-11-23_SCREENED_DWELL.json).

## Copied recording exports restored into native archives — 2026-11-23

`fss-archive restore-export` now connects independently pinned copied exports to
new native AVC/HEVC archives. It no longer requires the original archive or original
export directory. The sealed `ArchiveCodec::restore_recording` boundary (core commit
`0a5e743e0560c3c718215620663f04957c10de16`) rechecks the canonical root, all four
original objects, native packet reconstruction, caller scope and time scale under
the existing aggregate 32 MiB recording bound. Original bytes, roots, source-only
HEVC lookahead and decode gaps remain unchanged.

A full native preflight checks the entire copied bundle and prospective catalog
before destination creation. The second pass publishes one window at a time through
the existing native writer, using the remaining source read/operation allowance.
A descriptor-bound private destination shares one finite read/write/I/O account
through publication and cold reopening. Current privacy policy stays exclusively
owned through final receipt sync. Existing/aliased destinations are refused;
there is no overwrite, merge, automatic deletion or implicit resume.

Successful completion requires all selected windows indexed, exact roots and catalog
pages independently recovered, and a read-back verified `RESTORE_COMPLETE.json`
acknowledged durable. Failures after creation retain bounded observations and a
nonzero exit status, including acknowledged prefix counts, pending state and distinct
receipt visibility/durability. Selected original ordinals become new contiguous
ordinals; no original catalog/clock-index completeness or coverage is claimed.
The two receipt names are auxiliary foreign entries in native recovery, so they
require scan capacity and make `is_clean()` false while ordinary archive queries
remain supported. The implementation requires Linux GNU with procfs.

**The 29 authored Rust regressions remain unexecuted, and changed-code typechecking
was not achieved.** Eight core, thirteen CLI and eight actual-owner I/O cases cover
both codecs, cold queries after source loss, sparse/subset/empty selections,
source corruption/drift, scope/pin/codec errors, privacy policy, path substitution,
resource limits, cancellation and partial publication. Scoped pinned formatting,
independent source/API/owner review and whitespace checks passed. Two strict report
schemas accepted 30 coherent states and rejected 174 contradictions; their field
sets match the Rust emitters. Schema checks do not execute native restoration.

The initial clean baseline metadata probe ended at its explicit 600-second bound
in dependency compilation. Its cached continuation on the committed core tree
reached unchanged Asupersync 0.5.0, where rustc was killed by SIGKILL and Cargo
returned 101 before the changed reference or CLI code. The recorded supervisor did
not terminate that continuation; the cause beyond the signal is unestablished.
No compiler remains running, and no identical failed build was started again.
No dependency, test or qualification gate was weakened.

FSS-068 / `fss-x4a.13.8` stays `in_progress`; FSS-135 / `fss-x4a.13.19` stays `open`.
See [operator instructions](docs/ARCHIVE_EXPORT_RESTORATION.md),
[retained validation observations](docs/validation/ARCHIVE_EXPORT_RESTORE_2026-11-23.json)
and [the handoff](docs/SESSION_HANDOFF_2026-11-23_COPIED_ARCHIVE_RESTORE.json).

## Version-correct ONNX 18 native model execution — 2026-11-23

The bounded importer now explicitly admits default-domain opset **18** alongside
13/17, with ONNX IR still limited to 7–9. ReduceMean and ReduceL2 consume static
INT64 input axes under the new schema. Empty-axis Mean no-op preserves exact bits;
L2 no-op still executes separate F32 square and square root, including signed-zero,
underflow and overflow behavior. Split-18 requires explicit positive partitions
or a matching one-to-eight `num_outputs`, with ceiling-sized leading chunks and
a smaller positive final chunk. Pad/Resize admit only the equivalent existing
numerical subset and explicit supported defaults; new modes remain refused.

The implementation retains the original source-version gates and canonical
13/17 graph/parameter encodings, existing operator allowlist, source-bound importer
identity and original resource/cancellation limits. It adds no runtime opcode,
production dependency, dynamic shape/control execution or activation authority.

All **nine new opset-18 tests passed**, with zero failures, through the genuine
pinned Cargo harness (17.56 seconds of execution). They exercise scalar-through-
rank-eight reductions against independent ordered arithmetic, exact old-profile
graph bytes, no-op special values, missing/empty/static axes, even/uneven splits,
a composed pooled detector head, LayerNormalization/Where/Resize/Pad equivalence,
schema refusals, exact resource limits and every cancellation checkpoint. Both
production execution modes and canonical graph/Safetensors reload are exercised.
The six changed Rust paths and Cargo.lock stayed unchanged during that run.

An additional full attention regression run was stopped under substantial host
slowdown after the focused tests passed; it is not a completed regression result.
Earlier dated model results retain their own source scope. Package/CLI integration,
complete-workspace/Clippy/DSR qualification and trained-model quality are not
established by these tests. FSS-139 / `fss-x4a.14.10` remains open. See
[opset 18 reductions and partitions](docs/onnx_import.md#opset-18-reductions-and-partitions).

## Resumable analysis through damaged native video — 2026-11-23

`fss-event watch --stream-dwell --dwell-step-frames N --tolerate-decode-refusals`
now has a native AVC/HEVC continuation owner. The previous explicit refusal of
tolerant incremental video is replaced by the existing conservative IDR/IRAP
recovery source. Original damaged bytes remain in custody; each discontinuity
resets foreground, tracking, sampled dwell and health continuity. Hot steps retain
the decoder and spend the original allowances. Cold resume reconstructs the exact
picture-or-discontinuity prefix, including gap-only checkpoints and terminal drain.

Opt-in **checkpoint v5 (FMT-025)** and **progress v3** bind the recovery policy,
source layout, exact refusal runs and separately bounded encoded-byte and coded-luma
work across probes and restarts. Source positions, displayed pictures, refused inputs
and leading HEVC RASL omissions remain distinct. Accounting equality cannot replace
native EOF. No decoded picture means no successful complete scan. Original privacy,
custody, cancellation, terminal classifier and event publication fences still apply.
The implementation retains the v1–v4 byte paths for MJPEG and strict native video.

Nine native integration contracts and one real-process CLI regression covering both
codecs are authored. They exercise corruption and keyframe restart, hot/retained/cold
equivalence, more than 128 continuation items, gap-only and terminal retries, health
screening, CRA/RASL accounting, cumulative work exhaustion, cancellation, privacy
changes and immutable custody. Native compilation and execution remain pending.
A genuine executable build stopped in unchanged Asupersync with SIGKILL; a
separately scoped metadata check was interrupted by an executor reset while still
in that dependency, without a normal exit receipt or FSS source diagnostic.
The owned processes and Cargo locks were checked before releasing the compiler
lane. Independent source review, pinned formatting and the passing targeted v3
schema audit are not runtime proofs. This advances concrete slices of FSS-054 / `fss-x4a.12.3` and temporal state
under WP-090 / `fss-x4a.15`; broad malformed-media qualification remains open.
See [bounded native dwell continuation](docs/incremental_dwell.md#recover-through-damaged-native-video).

## Journal-independent archive restoration — 2026-11-23

`fss-archive restore-s3-object` restores an independently identified remote object
when the original local source and upload journal are unavailable. The operator
supplies the retained full-object SHA-256 and exact length, approved endpoint,
fresh bounded operation, and new output and receipt paths. Existing signed range,
stable ETag, complete digest and authority checks now release opaque verified
bytes through `verify_s3_object_with_bytes` (core commit `4a6711b2`). Retained media
requires an additional full-object allowance before allocation, remains bounded
at 64 MiB, and is zeroized on failure or drop. Receipt-only verification keeps
its streaming behavior. Independently pinned empty objects are supported.

The CLI closes the remote read owner before publishing a private local output.
Exact local authority rejects unsafe or occupied destinations before secret
access or provider contact, then uses exclusive creation through a pinned parent,
bounded writes, exact readback and file/directory sync under the original deadline.
The new `fss.s3_object_restoration_cli.v1` report separates remote verification,
receipt durability, output creation, verified local bytes and confirmed durability.
A local failure may retain a valid remote receipt or a private partial output;
neither is reported as completed restoration. Existing journal-bound restoration
keeps its historical custody checks and original upload state.

Seven native socket regressions and six process regressions cover multiple ranges,
empty objects, changed or corrupt bytes, final authority boundaries, separate memory
and local-publication budgets, absent source/journal files, unsafe destinations and
immutable output reuse. Exact pinned formatting and independent source review
passed. The standalone report schema passed the targeted repository audit and
partial-output, empty-object and unavailable-accounting state checks.
**The new reference/CLI code has no successful typecheck or test run.** Both an
executable build and a bounded metadata-only check stopped when unchanged
Asupersync 0.5.0 was killed by SIGKILL, before the changed targets. A separate
serialized executable retry was stopped after thirteen minutes in dependencies.
No validation compiler remains running. Source and schema checks do not establish
runtime qualification. FSS-068 /
`fss-x4a.13.8` remains in progress. Incident graph reconstruction, encryption,
independent replicas, future availability and public-cloud TLS remain open. See
the [operator workflow](docs/NATIVE_S3_OBJECT_UPLOADS.md#restore-from-an-independent-object-identity-after-journal-loss).


## Native static Boolean selection in ONNX models — 2026-11-23

The opset-13/17 importer now lowers static BOOL-mask `Where` over runtime F32
branches, with multidirectional broadcasting from scalars through rank eight.
Embedded BOOL initializer/Constant masks and existing static shape comparisons
are admitted; runtime conditions remain unsupported. Canonical 0/1 raw or
packed/unpacked int32 BOOL values are validated and charged as embedded controls.

Existing Reshape/Slice/Concat kernels copy selected bits, preserving signed zero
and subnormals and preventing unselected runtime NaN/Inf values from contaminating
a finite result. F32 initializers remain finite-only and RGB output admission is
unchanged. The complete broadcast/run expansion is preflighted under original
node, tensor, byte and work limits; mask scanning is metered and cancellable.
The existing integer shape-Where and Expand/Tile contracts remain intact. No
runtime opcode, IR format, generated F32 mask parameters or dependency was added.

All **12 new feature tests passed** on the genuine pinned Cargo test harness,
including a composed causal-mask/Softmax/MatMul graph, scalar/optimized execution,
canonical graph and Safetensors reload, all mask encodings, exact selected bits,
malformed/runtime refusal, resource boundaries and every cancellation checkpoint.
The complete existing attention harness then passed **130 tests, zero failures**,
with one pre-existing performance experiment ignored; the twelve new tests are
included in that total. The broadcast regression target additionally passed
34 tests (one existing ignored experiment), and the importer unit target passed
16 tests. These targets share kernel regressions; their totals are not a unique-test
count. This is native model execution evidence, not trained-model quality or
full-system qualification. See [static Boolean selection](docs/onnx_import.md#static-boolean-masks-selecting-f32-data).
This advances FSS-139 (`fss-x4a.14.10`); broader model and release gates remain open.

## Retained M2TS import and operator command — 2026-11-23

`fss-file import-ts --ts-framing m2ts192` now selects the framed parser through
the existing native retained-import owner. The default and explicit `ts188`
paths keep their previous request identity. M2TS uses a separate canonical
request version, and the original-source proof refuses disagreement between
request framing and extraction framing. Retained verification reconstructs the
complete original, including every prefix and unselected packet, under that
committed framing. Capture time remains unknown or an explicit operator assumption.

The command reports `ts_framing` and labels M2TS prefix clocks opaque/untrusted.
Exact retries, original-byte verification and publication ordering remain with
the existing owners. Eight native integration contracts, two proof-grammar unit
contracts and seven CLI contracts include both codecs, cold replay without the
loose source, corrupted prefix/unselected bytes, invalid framing and bounds,
version mismatches and verified operator reporting. Stale fixture assertions
now count all four AVC or six HEVC pictures in the repeated native recordings.

The underlying parser/receipt suite passed 35 tests and the original model
regression harness passed 118 tests, as recorded below. Native retained-import
and CLI compilation/execution remain **unverified in this session**. The actual
pinned, locked/offline reference integration metadata check first encountered
shared-filesystem ENOSPC. After removing only reproducible installer copies,
the retry reached unchanged Asupersync 0.5.0 and its metadata compiler was killed
by signal 9, despite the documented serial compiler settings. It emitted no
Rust source diagnostic and never reached the changed reference or CLI targets.
No replacement dependencies, fake owners or weakened test assertions were used.
Pinned formatting parsed all eight changed files; independent source review
found no blocker. See [operator workflow](docs/FILE_IMPORT_WORKFLOW.md),
[receipt semantics](docs/MPEG_TS_RECEIPTS.md) and
[the session handoff](docs/SESSION_HANDOFF_2026-11-23_M2TS_AND_SEQUENCE_MODELS.json).
FSS-054 / `fss-x4a.12.3` and broad media/release gates remain open.

## Verified archive media restoration — 2026-11-23

The bounded S3 retrieval owner now retains verified bytes for actual restoration.
`RetrievalObservation::verify_with_bytes`, committed in `b8282ec5`, returns an
opaque `VerifiedRetrievalBytes` only after every original part and the independent
whole-object SHA-256 match, final live authority/source checks succeed, and the
fresh reader settles. Its immutable borrowed bytes remain tied to the exact
settled receipt; debug output reveals only length, and dropping the value clears
its retained buffer. Failures return no partial media. The existing streaming
`verify` path keeps its previous cost and memory behavior.

`fss-archive upload-s3-restore`, committed in `70ea5053`, composes this owner
with separately scoped local output authority. It restores one object without
reopening the original source file, supporting both a completed upload and an
independently pinned positive completion observation of a locally indeterminate upload.
Original upload history, phase, custody origin and consumed authority remain
unchanged. The existing 64 MiB object and 256 KiB range limits apply; retaining
the object spends an additional full-object byte allowance before allocation or
any provider request. Local destination and receipt work is separately admitted.

Six new core regressions and two signed native loopback regressions cover exact
multi-part bytes, extra cost admission, partial budget exhaustion, final post-hash
deadline refusal, cancellation, corrupt/short/failed ranges and representation
changes. Five operator process regressions cover restored output, source removal,
unsafe output paths and independently observed indeterminate completion. Pinned
formatting of touched files and independent source review passed. The restoration
schema accepted 112 coherent states and rejected 13 contradictory states.

Three pinned, locked, offline executable-test builds stopped in unchanged
Asupersync 0.5.0 after SIGKILL, before project diagnostics. An initial metadata-only
check stopped at the same dependency. The last executable attempt ran after
session-owned compiler/cache/target artifacts moved off RAM-backed tmpfs, freeing
approximately 1.8 GiB, but still did not reach the changed code. A final metadata
attempt then stopped before rustc with ENOSPC when the overlay disk filled.
**The 13 new regressions remain unexecuted, and changed-code compilation was not
achieved.** No compiler attempt remains running.

Scoped pinned formatting, whitespace, schema checks and committed integrity checks
passed separately. Each feature commit's exact changed blobs passed its committed
manifest delta gate; only intended rows changed and the base manifest was preserved.
The Beads update touched only FSS-068 while retaining all other records. Generated
robot docs passed freshness checks on the clean committed CLI tree. Whole-workspace
formatting encountered pre-existing drift outside the touched files and was not
completed as a qualification gate.

FSS-068 / `fss-x4a.13.8` remains `in_progress`. Incident graph reconstruction,
public-cloud TLS, encryption, archive graph closure, independent replicas and
future retrievability qualification remain open. See the
[operator guide](docs/NATIVE_S3_OBJECT_UPLOADS.md) and
[archive restore handoff](docs/SESSION_HANDOFF_2026-11-23_ARCHIVE_RESTORE.json).

## Native one-dimensional model layers — 2026-11-23

The ONNX importer now accepts static F32 `[N,C,L]` Conv, MaxPool and AveragePool
under opsets 13 and 17. Exact unit-axis reshapes route sequence tensors through
the existing spatial kernels and restore rank three. Grouped/depthwise filters,
constant or runtime weights, optional bias, stride/dilation and admitted automatic
padding retain their native semantics. Pooling preserves supported ceil/floor
windows and include/exclude-padding divisors. Unsupported profiles still refuse.

The conversion adds no operator, dependency or durable format. Original source
and parameter values remain intact; existing rank-four lowering is unchanged.
All generated values, parameters and work share the original finite import
allowances. The separate importer fingerprint includes the new module. Existing
GlobalAveragePool rank support and RGB package image-input requirements remain
unchanged; this does not create an audio input or activate a model.

The genuine pinned `onnx_attention_execution` harness passed **118 tests, zero
failures**, with one existing performance experiment intentionally ignored.
All eight new feature tests passed, including independent convolution/pooling
oracles, actual scalar/optimized execution, artifact reload, legacy graph bytes,
malformed inputs, exact bounds and cancellation. Scoped rustfmt passed for all
five feature source/test files. The ordinary build was killed by signal 9 while
generating the test executable; a target-only rebuild with the documented serial
frontend/backend/linker, MIR0/fewer-names and codegen256 settings succeeded.
The exact original Cargo-built binary then ran serially, with no substituted
modules, removed assertions or changed dependencies. This is focused developer
validation, not full reference-crate or release qualification. See
[one-dimensional import](docs/onnx_import.md#one-dimensional-convolution-and-pooling).
This advances FSS-139 (`fss-x4a.14.10`); broader model and release gates remain open.

## Explicit M2TS extraction and retained-byte receipts — 2026-11-23

The bounded AVC/HEVC transport parser now admits explicit `TsFraming::M2ts192`
through `parse_framed` and `parse_framed_with_checkpoint`. Every four-byte prefix
remains in original custody and source hashing; payload mappings use absolute
original-file offsets. Transport continuity compares the inner 188-byte packet,
and opaque arrival prefixes never establish capture time or health. Existing
entry points still select standard 188-byte TS without guessing.

M2TS selects extraction receipt v2 with one canonical framing tag. Standard TS
retains its exact v1 encoding. Original/current parser limits, complete-source
verification, cancellation and corruption refusal remain enforced. New contracts
cover both codecs, source mappings, duplicate packets with different prefixes,
truncation/sync errors, exact limits and resealed version/framing substitutions.

The genuine pinned Cargo library suite passed **35 tests, zero failures** with
`cargo test --locked --offline -p fss-container --lib mpeg_ts -- --test-threads=1`.
It includes all existing transport contracts, the new M2TS framing/receipt cases
and the legacy byte fixtures. An independent comparison against the complete
unmodified parser and receipt encoder at `7286814285fa8c35912d6899f0605f035fcbfdba`
also confirmed identical 299-byte AVC and HEVC v1 receipts. Native retained import
and the operator command have separate validation scope. See
[MPEG-TS receipts](docs/MPEG_TS_RECEIPTS.md). This is scoped progress under
FSS-054 (`fss-x4a.12.3`); broad media and release gates remain open.

## Native part recovery and preserved cleanup allowance — 2026-11-23

The native positive-only ListParts implementation in `595573f` binds the exact
original upload, every dispatched part's length and SHA-256, and previously
acknowledged opaque ETags. Original deadline/cancellation checks apply throughout
the exchange; incomplete, denied, conflicting or malformed inventories remain
unknown. The concurrent CLI continuation in `ae8e15f` is preserved and reviewed:
it drops the uncertain adapter and reopens the durably accepted state before
sending any remaining part or conditional completion.

Part reconciliation now refuses **before admission** when only the final cleanup
operation remains. Only this original uncertain-part phase receives the extra
guard: Complete and Abort reconciliation may still spend their last operation
to establish a terminal outcome. Two new protocol regressions check no-spend
refusal, forged-owner precedence, a successful final Abort after recovery, and
terminal cleanup compatibility. Together with four parser and four native socket
tests, this session adds ten protocol/native regression functions. The three
concurrent CLI process tests are retained.

Five existing compiler errors in the archive, event-watch and inference-package
paths were repaired in `6978ad9`. Source/API review and exact pinned formatting
checks passed for this session's staged native/protocol Rust sources. An actual
pinned, locked, offline native-test build first hit shared-filesystem ENOSPC;
after moving this session's cache/target, it compiled fss-core and dependencies
but rustc was SIGKILLed in unchanged bincode_derive-next 3.1.1 before compiling
the new native implementation. The executor then disconnected again. No new
native test ran, and no changed-functionality compilation or release pass is
claimed. The hosted Rust run still had no assigned runner at the last check.

FSS-064 / `fss-x4a.13.4` and broader archive gates remain open. Exact scope,
blocked validation and targeted rerun commands are recorded in
[the native recovery handoff](docs/SESSION_HANDOFF_2026-11-23_S3_PART_RECOVERY.json).

## Native S3 continuation and HEVC recording liveness — 2026-11-23

`upload-s3-resume` now carries a positive lost-part reconciliation through to
remaining parts or conditional completion. Exact ListParts evidence first passes
the durable multipart owner; the CLI then discards the uncertain native adapter
and reopens the journal at the newly confirmed pin. Every continuation must
increase confirmed parts and the journal sequence, remains bounded by the original
part count, and recovers only the persisted remaining transfer allowance. One
verified source buffer is shared during an invocation. A recovered fully confirmed
inventory can finish without reopening the source. Inconclusive inventories still
settle locally as indeterminate, and later invocations do no source, credential or
provider work for that settled owner. The concurrent native inventory implementation
from `595573f` is preserved. See [native S3 uploads](docs/NATIVE_S3_OBJECT_UPLOADS.md).

Automatic and supervised HEVC recording owners now expose the same explicit
OPTIONS/default or empty GET_PARAMETER selection as their AVC counterparts.
The choice freezes before the first prepared request or admitted supervised
attempt and persists through Digest challenges and reconnect generations.
Invalid/late changes preserve owned work; rejected methods do not trigger fallback.
See [RTSP keepalive](docs/rtsp_keepalive.md).

Source and independent review cover the new CLI process regressions and six HEVC
loopback regressions. Local Rust execution and rustfmt became unavailable during
the session; no passing local test result is asserted. Hosted validation was queued
and remains supplemental, not release authority. FSS-064 / `fss-x4a.13.4` and
FSS-049 / `fss-x4a.11.7` remain in progress. Public TLS, archive graph/replica
qualification, real-camera support and full transport fallback are not closed by
these changes. The exact boundaries and next checks are retained in
[the session handoff](docs/SESSION_HANDOFF_2026-11-23_MULTIPART_AND_HEVC.json).

## Recovered archive verification, native detector integrity and AVC liveness — 2026-11-22

`upload-s3-verify` now also accepts a positive canonical completion observation of
a locally closed indeterminate upload through paired `--completion-observation`
and `--completion-observation-sha256` inputs. The private bounded receipt must
match its independent pin, exact unchanged journal head, original indeterminate
closure, intent, acknowledged part inventory, authority scope and chronology before
credentials or fresh read authority are admitted. A distinct owner then verifies
every original part and the independent whole-object SHA-256 through signed bounded
GET ranges. Canonical and operator v2 receipts link both evidence inputs while
preserving the original uncertain/indeterminate state and spend. The completed-upload
v1 path remains compatible; a successful HEAD alone is never proof of byte retrieval.
The existing approved local plaintext, 64 MiB object and 256 KiB range limits remain.
Public-cloud TLS, client-side encryption, archive graph closure, independent replicas,
repair and live-provider qualification remain outstanding.

Native package detection now binds its actual producer output before exposing the
public report fields. Conversion and retention verify the original canonical record,
complete JSON digest, source-capsule metadata and privacy binding; transplanted
inference/head results and edited JSON with recomputed hashes refuse before staging
or publication. Ordinary, sentinel and long-sentinel reports share the boundary.
Honest durable bytes and retries remain unchanged. This advances `fss-gefi6` Stage B
for one native producer; the global origin registry/interchange migration and historical
artifact attestation remain outside this slice. See
[detector producer integrity](docs/DETECTOR_PRODUCER_INTEGRITY.md).

Automatic AVC connection and recording owners now allow an explicit choice of
OPTIONS (the default) or empty GET_PARAMETER before the first prepared request.
The choice remains fixed through Digest authentication and supervised reconnect
generations. It preserves original request deadlines, source transfers and shared
resource accounting; a server refusal does not silently select another method.
Full transport fallback/reconnect and device qualification remain open.

Existing `fss-core` `provenance_contract` tests passed: **79 passed, 0 failed**. This
baseline result does not execute the new detector, archive or AVC regressions.
The normal pinned locked/offline `fss-reference --lib` check was killed by SIGKILL
while compiling unchanged Asupersync 0.5.0, before edited-crate diagnostics. A separate
single-frontend-thread object-test attempt ended with the same SIGKILL. No new-crate
compilation or native regression execution is established; the supplemental compiler
flag was diagnostic only and did not change repository configuration. Formatting, whitespace, independent
source reviews and exact v1/v2 report/schema field checks are separate static evidence.
All four broad Beads remain in progress. Exact commits, blocked validation and native
rerun commands are in the
[session handoff](docs/SESSION_HANDOFF_2026-11-22_RECOVERED_ARCHIVE_AND_PRODUCER_INTEGRITY.json).

## Request cancellation through selected learning explanations — 2026-11-22

The caller's existing RequestControl now reaches `explain --learning-root` session
admission, cancellable deployment reconstruction, selected publication/object and
tombstone checks, final session verification, response construction and delivery.
The original synchronous inspection API remains available. This completes the
selected-learning increment on top of the concurrent event-explanation cancellation
work, without changing its current/historical/custody/counterfactual behavior.

Cancellation after a verified anchor returns a payload-free response using that
retained anchor; it does not reopen storage to manufacture a diagnostic. A response
that exceeds its context allowance also renders from the completed inspection.
Already started runtime clock/expiry admission settles its journal and pin under
the existing session lock, and its durable state is preserved even if private
output is discarded. Cancellation remains cooperative at bounded native phases;
one filesystem operation already in progress is not preempted.

Four new native/CLI regressions cover cancellation before admission, selected-object
read boundaries, current and retained learning selections, context-bound refusal,
late cancellation after the deployment becomes unavailable, and durable clock
watermark preservation. Pinned formatting, whitespace checks and independent
source review passed; Rust tests remain unexecuted because the dependency build
was killed in unchanged Asupersync 0.5.0. FSS-177 remains open for broader transport
and qualification work. See the [session handoff](docs/SESSION_HANDOFF_2026-11-22_S3_RETRIEVAL_AND_LEARNING_CANCELLATION.json).

## Independent native S3 object byte verification — 2026-11-22

`fss-archive upload-s3-verify` now verifies one locally completed object without
reading its original source file. A fresh read-only owner, distinct operation,
deadline and allowance issue signed GET ranges of at most 256 KiB for objects up
to 64 MiB. Each response must bind the exact custody origin, intent, plan, root,
length/range and one strong ETag; later requests sign If-Match. The owner checks
every original part checksum and a separate independent whole-object SHA-256.
Metadata-only acknowledgement cannot produce a verified byte result.

The original completed journal, upload owner and historical spend remain unchanged.
The fresh child has exactly ReadMedia, AdapterNet and AdapterAuth, settles after
failures/cancellation, and records an immutable bounded receipt with explicit
NotObserved/Unknown/Mismatch/Verified outcome, partial counts and charged work.
The operator report and private exclusive receipt distinguish byte verification
from receipt durability; success requires both and local settlement.

Twenty new regression functions cover core ownership/receipts, native range and
framing faults, representation changes, corrupt bytes, budget/deadline/cancellation,
and actual CLI upload-to-verification workflows with the source file removed.
These tests are authored; Rust execution remains unverified. Both pinned single-job
checks were killed while compiling unchanged Asupersync 0.5.0, before project
diagnostics. Pinned formatting, source review and static contract checks are
recorded separately from executable qualification.

This advances FSS-068 without closing broader archive qualification. The original
v1 path requires a locally Completed/Verified upload; the recovered-archive extension
above also accepts an independently pinned positive completion observation of an
indeterminate completion under fresh read authority.
Public-cloud TLS, client-side encryption, graph publication/closure, replica
independence, repair scheduling and live provider qualification remain outstanding.
See [verification commands, semantics and costs](docs/NATIVE_S3_OBJECT_UPLOADS.md).

## Native S3 completion reconciliation and independent observations — 2026-11-22

The native archive path can now resolve an uncertain complete request using one
signed, bounded, read-only HEAD observation. Positive evidence requires exact
intent/plan/root metadata, the complete composite SHA-256 and part-count suffix,
planned object length, opaque ETag and unambiguous response framing. A stable
journal custody origin is signed before initiation and must match the observed
object. This prevents an older object from another journal with the same semantic
intent from falsely closing a still-active upload. Missing, denied, conflicting,
legacy-without-origin and malformed evidence preserves uncertainty.

`CompletionObservation` supplies a fresh single-attempt owner for uploads already
closed locally as indeterminate. It uses a distinct operation, finite deadline and
separate allowance, retaining original identity/privacy restrictions and persisted
network/authentication revocations. Only network, authentication and status-read
grants are present. The historical journal, old indeterminate receipt, mutation
owner and original spend remain unchanged. Its bounded canonical receipt separates
Completed, Unknown and NotObserved, with strict decoding and exact source pin,
authority, time and consumption bindings. Existing checkpoint formats are unchanged.

`fss-archive upload-s3-reconcile` makes this usable after restart and after the
original upload deadline. It verifies the journal/intent before credential access,
needs no source-media read, and writes a separate immutable private receipt using
exclusive creation, exact stable readback and file/parent fsync. The new
`fss.s3_completion_observation_cli.v1` report separates historical upload state,
new observation result, local settlement and receipt durability. A successful
pending-owner reconciliation also now reports its terminal receipt and closes its
parent scopes correctly.

Twenty-eight new regression functions cover native HEAD framing/proof faults,
actual cold journals, same-intent/different-journal collisions, fresh observation
authority/cancellation/time/budget, origin continuity, strict receipt decoding,
private immutable receipt files and real CLI subprocess flows. These are authored,
not executed. Independent source/API reviews, pinned formatting, schema/robot-doc
checks and touched layered manifests passed. The exact pinned production check
was killed with SIGKILL in unchanged Asupersync 0.5.0 metadata before FSS diagnostics;
no project typecheck, Rust test pass, live provider or release qualification is claimed.

FSS-064 remains in progress. Lost initiation/part/abort acknowledgements still need
other conclusive evidence. Public-cloud TLS, client-side encryption, encrypted
archive-graph publication and general retrievability remain larger outstanding
archive integrations. The bounded completed-object byte verification slice above
advances the independent-read gap. See the [operator guide](docs/NATIVE_S3_OBJECT_UPLOADS.md)
and [session handoff](docs/SESSION_HANDOFF_2026-11-22_S3_COMPLETION_RECONCILIATION.json).

## Native local S3 object upload path — 2026-11-22

The existing durable multipart owner now has a native signed HTTP transport and
three archive operator commands: `upload-s3-prepare`, `upload-s3-resume`, and
`upload-s3-abort`. Preparation verifies the entire independently pinned source and
retains the initial journal before provider work. Resume requires that minimum
pin, the exact original route/source/operation/plan and original allowance;
acknowledged parts and spent work survive cold recovery. Known staging can abort;
uncertain provider outcomes retain explicit local indeterminate settlement.

The native adapter uses the existing first-party HMAC/SHA-256 implementation and
Asupersync HTTP codec. Every signing/socket boundary checks actual scoped authority,
bounded work and time. It verifies independent part checksums, preserves opaque
ETags, conditionally completes without overwrite, and validates the full success
XML plus composite checksum. An HTTP 200 error body is not successful completion.
A fallible source driver durably admits exact planned ranges before callbacks and
rechecks cancellation/deadline afterward. The CLI adds separate scoped filesystem
ownership, private credential-file admission and a complete redacted v1 report.

The admitted scope is one object up to 64 MiB, Linux x86-64/AArch64 local filesystem
ownership, and explicitly approved pinned loopback/private HTTP endpoints. This
initial slice added no public-cloud TLS, client-side encryption, archive graph closure,
conclusive native reconciliation after lost ACK, or independent retrievability claim;
the later completion-reconciliation section above advances that specific gap. Broader
FSS-064 remains in progress; previous closed FSS-063/FSS-130 protocol slices are not
mistaken for end-to-end provider qualification.

Pinned formatting, source/API review and schema/digest/robot-document checks passed.
New Rust regressions cover source/cancellation/journal faults, AWS SigV4 vectors,
native sockets and cold journal reuse, filesystem ownership and actual CLI processes.
Their execution is not claimed: the normal pinned integration check was killed
while checking unchanged Asupersync metadata before new FSS diagnostics. Exact
validation results and any subsequent attempt are in the
[typed handoff](docs/SESSION_HANDOFF_2026-11-22_NATIVE_S3_UPLOADS.json).
See the [operator guide](docs/NATIVE_S3_OBJECT_UPLOADS.md).

## Cooperative legacy metadata reads — 2026-11-22

The existing MCP/native `RequestControl` now reaches `doctor --root`, current
and historical event queries, and unsessioned orientation. Doctor admits each
read-only filesystem, journal and lock-table capability call before and after it
runs; observed cancellation discards the partial report. History and snapshot
reconstruction check the same request owner around bounded reads, including empty
snapshots and final delivery. Existing synchronous entrypoints remain available.

Before a complete verified snapshot exists, `ERR-CLI-READ-CANCELLED-001`
distinguishes cancellation from missing/corrupt storage. After verification,
query/orient return the existing cancelled envelope with null payload, no
continuation and no affordances. Rendering uses the completed observation and
never reopens storage to invent a newer anchor. Ordinary read budgets and semantic
identities remain unchanged; no session/effect owner or durable receipt is replaced.

Nine core and six CLI regressions are authored for zero-I/O pre-cancellation,
sticky capability refusal, post-read cancellation, current/historical parity,
late delivery, complete request identities and cancellation rendering without a
store. Independent source review, pinned formatting, schema validation and generated
robot-document checks completed. The restored host killed the test build in unchanged
Asupersync and a lower-memory type check in libc before project diagnostics; no Rust
test pass is claimed. The whole-tree manifest gate reports 511 existing findings,
none on the 30 changed paths checked at that point. The docs qualifier was interrupted
under host pressure after reporting environment and existing policy issues. Local
qualification remains incomplete; see the handoff for exact attempts and limits.

Cancellation remains cooperative: a running bounded OS call or pure projection
phase cannot be preempted. Trauma-guard derivation is bracketed as one existing
bounded phase. Explain and broader request-envelope admission/qualification remain
outstanding. FSS-177 / `fss-x4a.25.2` stays open.

## Immutable native ONVIF analysis and commands — 2026-11-22

The new `NativeOnvifRead` API reconstructs complete tracks, lifecycle and zone
reports through the existing immutable source verifier while a capture writer
retains its publication lock. Two complete source passes share one custody/work
allowance. Opening and final authority observations share a separate bounded
metadata allowance; neither creates a store, repairs a journal nor reconciles
effects. Missing or torn authority histories, deletion, drift and failed admission
refuse the complete report. Native synchronous task admission can remain non-Sync.

Seven integration regressions are authored for complete XML/RTP/empty reports,
writer-held reads, exact shared bounds, absent/torn journals, final-check races,
cancellation and missing roots. Independent source review and pinned formatting
completed. Native compilation and test execution remain unverified after dependency
builds were killed by host resource pressure. The native `tracks`, `lifecycle` and
`zones` commands now use this owner with read authority only, retaining complete
native rows and explicit vendor-value
disclosure. Their v2 envelopes expose source filesystem calls and separate
metadata payload counters; v1 schemas and pure projection identities remain
unchanged. Actual-process writer-held and no-repair regressions are also authored
but unexecuted. See `docs/ONVIF_IMMUTABLE_NATIVE_READS.md` for flags, accounting and
compatibility. This implementation is not local qualification or closure of
FSS-046 / `fss-x4a.11.4`.

## MCP request regions and original deadlines — 2026-11-20

Each admitted Unix MCP native request now carries one 60-second cooperative
deadline through queueing, output-space admission and its distinct Asupersync child
region. Queue expiry refuses execution; active expiry and explicit cancellation
cancel only that request. The controller joins the exact native closure before
closing its region and preserves every completed native result, including effects
that committed before cancellation. Panic, indeterminate outcomes and region
failures seal intake and prevent queued successors from executing.

Replies now retain their original enqueue time through partial writes and pending
flush. Their absolute 30-second delivery allowance cannot be renewed by trickle
output or newer metadata replies. Every write, including the final newline and
interrupt retries, checks the oldest pending delivery deadline. Existing full
allocation accounting, native-result reservation, permanent session IDs and shared
stdio ownership remain in place.

Seven exact-production Outbox contracts passed with the pinned compiler in a small
standard-library-only harness, including three new deadline contracts. The exact
production response-delivery policy also passed its original-age/pending-flush
contract in isolation. Five integrated lifetime contracts are authored; their native compilation and execution
remain unobserved after the earlier dependency compiler SIGKILLs in unchanged
Asupersync. No integrated or production qualification is claimed. Filesystem work
and admitted effects remain cooperative, so 60 seconds is a cancellation deadline,
not a hard termination guarantee. FSS-177 / `fss-x4a.25.2` remains open for deeper
native checkpoints, full request-envelope admission and qualification.

## Permanent MCP request identities — 2026-11-21

Live Unix MCP sessions now retain up to 4096 exact request identities across protocol
refusals, native execution and complete response delivery. Reusing an ID returns an
uncorrelated `-32600` error, so a late cancellation cannot acquire authority over a
replacement request. Valid IDs consume their reservation before parameter or phase
checks; numeric and string identities remain distinct. The next new ID at the ceiling
receives an owned `-32000` refusal, seals input admission and drains already accepted
native commands and replies without executing the refused command.

Eight identity contracts and one controller exhaustion/drain contract are retained.
Two output/initialization contracts now check refusal after flush, and the real native
follow cancellation contract also rejects a retired ID before attempting a session
write, then verifies late cancellation and responsive ping leave the deployment tree
unchanged. The current output allocation accounting, native-result reservation,
shared stdio ownership and synchronous reference adapter are preserved.

These additions have source review only; their integrated compilation and execution
remain unobserved after the dependency build was killed in unchanged `asupersync`
before reaching edited FSS crates. No test pass or production qualification is claimed.
This advances `fss-x4a.25.2` / FSS-177; integrated request-region/deadline proof and
full transport qualification remain open.

## Native request cancellation and MCP response ownership — 2026-11-20

The native CLI facade now accepts a borrowed request cancellation probe. Sixteen
source-query adapters, hydration, status, ordinary/durable follow, session-clock
admission and effect-observation waits use their existing native checkpoints.
Already admitted effect mutations retain their original clock, durable owner and
actual outcome; request cancellation never invokes the approved effect-cancel tool
or retries dispatch. Existing synchronous CLI entrypoints retain their behavior.

The concurrent Unix MCP scheduler now uses that facade with serial owned execution,
responsive control messages and graceful EOF drain. Its response handling now keeps
request IDs reserved through complete output and flush, refuses duplicate IDs before
protocol-state changes, and reserves the largest allowed native reply before starting
work. Control replies cannot spend that reservation. The output owner accounts for
complete allocations and bounds write attempts; the shared stdio lease safely owns
nonblocking flags and their restoration.

Six real Unix I/O tests and four generic production output-queue tests passed with
the exact pinned compiler and genuine dependencies. Thirteen existing cancellation
and MCP parser contracts also passed in an exact-source harness. Seven new native
facade/clock contracts and five new integrated controller contracts are retained;
the concurrent effect/follow/source cancellation regressions are preserved.
Integrated compilation and execution remain unverified: the locked source check
ended with rustc SIGKILL in unchanged `asupersync 0.5.0` before reaching FSS crates
(79.120 seconds, peak child RSS 2,712,712 KiB). The termination cause is unproven.

This advances `fss-x4a.25.2` / FSS-177 without closing or qualifying it. Legacy event
reads, doctor, orientation without a session and retained probe kernels still need
deeper request checkpoints. Full envelope admission, durable MCP task projection
and production qualification remain open. See
[MCP request semantics](docs/MCP_READ_ONLY_REFERENCE.md#request-ownership-and-cancellation-on-unix)
and the [typed handoff](docs/SESSION_HANDOFF_2026-11-20_MCP_REQUEST_LIFECYCLE.json).

## Retained media reading and replay alongside capture — 2026-11-20

`fss-video read` and `verify`, `fss-replay-dwell inspect` and `verify`, and
unapproved `fss-export media` now use one sealed immutable retained source. They
can operate while capture holds the writer, without acquiring a publisher or
entering restart recovery. A concurrent authority advance invalidates the read
and requires a fresh request; this is not uninterrupted historical-snapshot
service across new capture commits.

Video verification still replays the complete original range. Dwell verification
reconstructs the exact retained recipe and matches the complete native trace,
classifier outcome and event. Media previews preserve canonical report, record,
manifest and approval identities, including reviewed long-event and package-event
custody. Approved exports and video publication retain their exclusive owners.

Opening metadata, source and pixel reads, execution and final rereads share one
nonrenewing allowance. Complete reports remain buffered until final metadata,
custody, publication, privacy and authority validation succeeds; optional video
pixel exports start afterward. Missing or torn effects histories refuse without
repair. Read defaults are 1 GiB and 1,000,000 attempts, with maxima of 4 GiB and
4,000,000 attempts. Read admissions use cooperative deadlines. Reviewed-media
lineage reserves every canonical history and distinct witness reread within its
existing native ceiling.

Twenty-three new regressions cover held-writer operation, exact and one-less
budgets, native/approval parity, late corruption, privacy changes, cancellation
and refusal without partial output or history repair. Fourteen are native
integration tests, five launch real CLI processes, and four exercise the media
CLI binary directly. One existing reviewed-lineage budget regression is updated.

Scoped pinned formatting, whitespace/conflict checks, independent source review
and locked offline Cargo target discovery passed. Compilation did not reach the
edited FSS crates: the final protected serial check ended with Cargo SIGKILL
(exit 137) after 63.6 seconds in dependencies, without a Rust diagnostic. Earlier
attempts were interrupted or lost their executor. No new runtime test executed,
and the termination cause is unproven. Dependencies, toolchain pins and release
gates remain unchanged; no broad Bead closure or qualification is claimed.

See [video](docs/native_video_publication.md), [dwell replay](docs/native_dwell_replay.md),
[original-media export](docs/ORIGINAL_MEDIA_EXPORT.md), and the
[session handoff](docs/SESSION_HANDOFF_2026-11-20_IMMUTABLE_MEDIA_READERS.json).

## RTSP requests bound to the approved transport authority — 2026-11-20

The TCP send queue now rejects an immutable prepared request whose first request-line
authority differs from the link's exact owner-approved authority. The check uses the
existing RTSP URI validator and exact host/case/port semantics, including for Digest
authorization retries. A refusal returns the unchanged request with payload-free
`TcpError::RequestScope`, before retention, send-budget reservation or socket I/O.
Matching requests keep their exact wire bytes, and a refused foreign request does not
consume the valid route's send allowance.

Three regression contracts cover eight mismatched authority forms, genuine SHA-256
Digest retries, request preservation, diagnostic redaction, unchanged socket counters
and send budget, continued use of the valid link, and exact matching dispatch.
This establishes request-target/transport-authority binding; same-authority session,
ingress and generation permissions remain the owner's responsibility.

Independent source review and scoped pinned formatting/whitespace checks completed
before the executor became unavailable. Captured source was recovered through GitHub;
the recovered client and TCP blobs match the observed local diff identities. Native
RTSP tests were not executed to an observed result. No deployment or release
qualification is claimed. The [session handoff](docs/SESSION_HANDOFF_2026-11-20_RTSP_AUTHORITY.json)
records the source identities, exact retry command and the prior ledger checkpoint.

## Durable append staging without historical cloning — 2026-11-20

Durable evidence append now validates and retains one successor snapshot and batch.
Previously it cloned every historical reference snapshot and batch before each journal
write. An exclusive installation guard keeps the basis stable through persistence;
successful writes publish the already validated successor without another fallible
semantic check. Indeterminate writes retain a private token tied to the original live
ledger and exact basis. Failed reconciliation preserves the token, and a proven
uncommitted write leaves the canonical prefix unchanged. Cloned ledgers receive distinct
owner seals even when their anchors are identical.

Seven core tests, four journal cut-point integration tests and a compile-fail borrowing
example cover owner isolation, private staging, abandonment, repeated suspension,
reconciliation refusal, exact journal bytes and cold replay. Existing journal bytes,
roots, history, duplicate classifications and sealed-lineage rules remain unchanged.
Historical snapshots are still retained, successor materialization still scales with
current objects, and identity maps can still allocate after the durable decision.
No measured speedup or bounded-history claim is made.

Independent reviews completed. Scoped pinned formatting ran before the executor failed;
recovery used the exact captured pre-format source with simple formatting corrections,
so final formatting remains unverified. The first serial core/ledger build exited 101
with rustc SIGKILL while compiling fss-core, before tests. The no-debug, nonincremental
retry lost its execution environment before its outcome could be read. No executable
test pass, full-workspace qualification or broad FSS-102/FSS-033 closure is claimed.
Source is preserved through GitHub, with changed-file digests and exact retry commands in
the [session handoff](docs/SESSION_HANDOFF_2026-11-20_LEDGER_STAGING.json).

## Detector and export previews alongside capture — 2026-11-20

Fresh `fss-infer package-detect` previews use the sealed immutable retained owner for
ordinary detection, short sentinel bursts and whole-recording sentinel analysis. The same
native codecs, trained package, privacy masking and canonical reports are used while the
deployment writer remains held. Explicit `--retain yes` still requires the exclusive owner.
The concurrent detector hardening described below is preserved.

Unapproved `fss-export event` and `fss-export-package pack` requests also use immutable
readers. They preserve exact redacted records, package bytes and approval identities without
initialization, lock acquisition, recovery or effect reconciliation. Event previews require
only export-prepare authority and do not hydrate source media or model children. Portable
packages keep the committed export's existing principal, recipient, expiry and capability
checks. Approved publication and approved file copies retain their operational owners.

Each complete response remains buffered until snapshot, journal, publication, deletion and
selected-payload checks pass under one nonrenewing allowance. Opening metadata and final
rereads consume the same budget. An open writer is supported; a concurrent authority or
privacy change refuses the result and requires a new snapshot. Missing or torn histories
are refused without repair. Preview-only limits cannot change approved-write semantics.

The shared event-lineage verifier now reads and checks each separately retained canonical
revision witness, registering it for immutable final revalidation. Previously it checked
availability without hashing the witness bytes. Reviewed whole-source exports reserve all
shared lineage and witness rereads within their existing 64 MiB bound. Native long-event
replay also reserves its additional witness read. The existing review test's private
authority-field access was corrected through supported capability narrowing.

Twenty-six new regressions cover native parity, JPEG/AVC/HEVC modes, active writers, exact
approval publication after releasing the writer, source/model independence for redacted
previews, complete read allowances, late custody/privacy/authority changes, cancellation and
no-repair behavior. An existing native replay budget regression was strengthened.
Independent source reviews, scoped pinned formatting and whitespace checks completed before
the executor failed. The final replay-budget refinement could not complete its formatting
recheck. Focused executable verification remains pending: all three serialized checks ended
in unchanged `asupersync 0.5.0` with rustc SIGKILL before reaching the edited crates. The last
check exited 101 after 186.445 seconds, with 1,216,820 KiB reported peak child RSS and no
source diagnostic. No new Rust runtime tests executed.

Reviewed source was preserved through GitHub after the executor became unavailable. Changed
source digests are registered; the interrupted full-worktree integrity audit is not claimed
as passed. No detection-quality, real-device, full-workspace or release qualification is
claimed, and broad FSS-076/FSS-078/DOC-012 Beads remain open. See the
[session handoff](docs/SESSION_HANDOFF_2026-11-20_IMMUTABLE_PREVIEWS.json) for exact checkpoints,
negative build evidence and next functional work.

## Detector preview custody and FLV initialization — 2026-11-20

Fresh unretained package detection, short sentinel bursts and whole-recording
sentinel previews now use the immutable retained source while capture holds its
writer. The concurrent preview implementation is preserved; native analysis now
also checks that its context owns that source root and that the durable authority
head is unchanged before and after computation. Both replay and scalar
cancellation remain active through completion and the final CLI read. Preview
delivery revalidates the complete opening metadata snapshot, selected custody and
current authority under one nonrenewing allowance, with a 16 MiB JSON ceiling.
Retained publication keeps the exclusive writer and existing canonical reports.

Five new native integration contracts cover MJPEG/AVC/HEVC parity, active capture,
exact cumulative allowances, late source/capsule/manifest/publication damage,
privacy authority drift, wrong-root ownership, and early/final cancellation.
Two additional CLI regressions cover scalar cancellation at the last retained
read and an effects journal torn immediately before delivery, across all three
preview modes. The existing six preview CLI contracts remain in place. Both
targets are included in the focused retained-perception script. See
[detector and sentinel previews](docs/SENTINEL_DETECTION.md).

`fss-probe --parameters` now also reads a bounded standard FLV AVC sequence
header through the existing packet framing and AVC configuration parsers. It
keeps original SPS/PPS spans, checks independent byte/NAL/geometry/tag limits and
refuses unsupported first-video forms without heuristic recovery. Eleven new
fixture-based tests cover exact metadata, every truncated prefix, malformed
framing, opaque skipped payloads, limits, cancellation and mutations. This is a
configuration-prefix result, not a claim about complete or playable recordings.
See [media probing](docs/MEDIA_PROBE.md).

Independent source review completed for both increments; pinned formatting and
whitespace checks completed for the FLV implementation. Executable validation
remains pending: the exact pinned compiler was restored, but the shared host
repeatedly disconnected, and a serial no-debug Cargo attempt was killed during
unchanged dependency compilation before any new tests ran. The environment then
became unavailable. No full Cargo, release-lane, detector-quality or broad
FSS-053/FSS-077/FSS-078 qualification pass is claimed.

## Operator review alongside capture — 2026-11-20

`fss-review show` and unapproved `investigate`, `resolve` and `reject` requests
now use one immutable retained source while capture holds the deployment writer.
Canonical event and review metadata, complete revision lineage and native receipt
identities are verified without acquiring a publisher or invoking recovery,
models, media decoding or effects. Exact review records, successor events,
approval digests and ordinary JSON remain compatible. Approved publication keeps
the exclusive owner and rechecks its existing authority and effect constraints.

The complete JSON remains buffered until final snapshot, journal, publication
and retained-payload validation succeeds. Preview-only cumulative byte/read
allowances include opening metadata and final rereads. The read owner has a
cooperative 60-second deadline and a 4 MiB JSON ceiling. New review preparation
refuses absent/incomplete effect history as unknown, as well as outstanding
operations; metadata display and exact already-published retries retain their
separate read semantics. See [operator event review](docs/EVENT_REVIEW.md).

Seven real-deployment contracts cover active-writer show and all preview actions,
exact native JSON/approval/receipt parity, exclusive publication, committed retry,
final read budgets, cancellation, late provenance damage, effect-only journal
changes and missing-journal refusal without reconstruction. Independent source
reviews, scoped pinned formatting and whitespace checks passed. The local core
and RTP packet suites passed 199 and 50 tests respectively; the independent review
model passed 5,184 scenarios and its late-effect guard. These results do not
execute the changed review/corroboration/reconnect Rust graph. Feature-specific
execution remains pending: after restoring the exact pinned toolchain, both the
ordinary and supplementary low-memory checks were killed while compiling
`asupersync`, before reaching FSS code. The last attempt reached 4,472,264 KiB
peak child RSS. Existing build artifacts survived in Cargo's newer directory
layout; no build-cache loss is inferred. No release qualification or broad
FSS-087 closure is claimed.

The policy lane on parent `515e853` plus the staged review changes failed on
pre-existing dependency-admission/metadata findings, an experiment toolchain
override, missing digest registrations and unrelated documentation links.
Concurrent commit `1af85e1`, incorporated before this publication, adds those
digest registrations and adjusts ignored build directories. The policy lane
has not been rerun against that successor, and no aggregate pass is claimed.

## Per-session senders in bounded RTSP reconnect — 2026-11-20

`fss-capture-rtsp reconnect --ssrc auto` now admits finite AVC/HEVC reconnects
and campaigns through the existing native per-session owner. Each explicitly
enumerated attempt learns its sender once from SETUP or selected RTP and retains
that actual identity, including zero, in original packets and terminal reports.
No packet state, clock baseline or continuity claim crosses attempts. A sender
switch within a session stops the run without a successor.

The outer plan binds an explicit automatic-sender policy. Numeric plans preserve
their historical approval bytes; numeric, child and changed-limit approvals
cannot authorize automatic reconnect. Source-datagram retention continues to
require a numeric sender. Attempt ceilings, retry admission, archive settlement,
history and separately approved offline recovery keep their existing owners.
This advances FSS-049 without closing the broader VIT-021 standing-envelope/VFR
scope or the D7 standing-recorder decision.

Four native process contracts exercise exact approval before effects, two-session
AVC/HEVC reconnect and campaign capture with different senders, numeric zero,
retained RTP reopening, history/recovery, mid-session refusal and unresolved
senders at the exact attempt limit. Planner tests preserve source-retention
exclusion. Source review, scoped pinned formatting and integrity checks passed;
the new executable contracts remain unverified because of the execution-host
and dependency-compilation limits recorded in this status. No device or release
qualification is claimed.

## Corroboration advice delivery during capture — 2026-11-20

Whole-recording immutable corroboration now uses the same strict final advice
validation and `event_fusion:long_corroboration_delivery` cancellation boundary as
the exclusive publishing owner. Health-degraded diagnostics remain readable;
they cannot pass the calibrated-advice gate. Retained-source admission and
retained model/geometry reads preserve the pre-existing deployment and spool
error families for callers using the native owner.

Focused contracts cover complete-recording and retained-recipe parity while the
writer is held, canonical proposal and actual trained-advice identities, both
cameras' quiet capsules and source tails, health refusal, exact cumulative read
allowances, privacy drift, final cancellation, and refusal without journal repair.
The existing CLI contracts cover the immutable whole-recording route; an added
regression checks the final advice checkpoint through both storage owners.

Independent source review and pinned-nightly formatting completed. The local
`fss-core` library suite passed all 199 tests. Focused execution of the changed
reference/CLI graph remains pending: multiple builds were killed while compiling
the existing `asupersync` dependency, and a lower-memory retry stalled before FSS
compilation. No release qualification or broad requirement closure is claimed.

## Immutable complete-recording analysis and trained-zone reads — 2026-11-20

Unapproved whole-recording two-camera corroboration now uses the same sealed
immutable retained source as short previews. Both recordings, retained geometry
and model custody, quiet capsules and final checks share one nonrenewing read
allowance. Native analysis and rendering remain shared with the publication path,
including entries beyond the short window and MJPEG/AVC/HEVC execution. Historical
health diagnostics remain readable while derived advice and publication keep
their strict health gates.

`fss-event verify` now replays retained watch, dwell and corroborated events without
acquiring the capture writer or running restart recovery. Exact revision/provenance
pins and explicit native execution admission remain mandatory. Complete analyses
and the committed event must match, followed by source, snapshot and registered
payload validation. Emitted verification commands preserve the aggregate read
allowances and accept both create-only exports.

Unapproved `package-zones analyze`, retained `read` and `occupancy` also use the
immutable owner. Their canonical report and approval identities remain unchanged;
screened operation-cost receipts include the final native revalidation pass.
Queries leave unresolved effects and recovery artifacts untouched. Approved
retention and publication retain the exclusive writer and existing authority.

All three paths can coexist with an open writer but refuse an authority advance
during their pinned read; callers retry against a stable committed snapshot.
Responses remain private until complete final checks pass. The default shared
allowance is 1 GiB / 1,000,000 read attempts, bounded by 4 GiB / 4,000,000 attempts,
with a cooperative 60-second deadline at retained-read admissions.

Independent source reviews and per-batch pinned formatting completed. The integrated
production `fss-event` graph passed pinned-nightly Cargo checking before the final
package health-cost rendering correction. New and expanded contracts cover
active-writer parity, complete native replay, exact final-read budgets, cancellation,
late source/capsule/event damage, privacy drift and torn journals. Their executable
runs remain unverified: dependency code generation was killed, and the later native
test-target metadata check was interrupted after approximately eleven minutes under
shared host pressure without a compiler diagnostic. A final production recheck
also stalled before producing output. No new runtime test-pass or release claim
is made. Broad fusion, tracker and VIT-012 beads remain open. See the
[session handoff](docs/SESSION_HANDOFF_2026-11-20_IMMUTABLE_ANALYSIS.json) for the original
continuations. Fresh unretained detector/sentinel previews are now implemented;
see the detector preview section above for current behavior and validation scope.

## Native event preparation and local agent rehearsal — 2026-11-17

Package-event preparation now verifies a previous publication through either sealed
retained-source reader, including while a capture writer is open. The renewed
prepare uses the same canonical event, provenance and approval identity. Publishing
still requires the exclusive writer and revalidates the approval.

The local stdio MCP rehearsal preserves the typed refusal when a rich situation
exceeds the `pulse` budget and completes the mission using `brief`. During resume,
the reply parser admits the embedded native response under the existing MCP
output ceiling. The same mission exercises all fourteen operations, including
an approved loopback alert, reconciliation and follow. See
[MCP transport limits](docs/MCP_READ_ONLY_REFERENCE.md#wire-behavior-and-limits).

Pinned-nightly Linux checks compiled every workspace target. Focused fixture runs
passed native capture, MPEG-TS import, recorded media export, recording discovery,
UTC queries, immutable-event, and CLI/MCP session contracts. Physical coverage,
production provider delivery, and aggregate local release qualification remain open.


## Immutable temporal watch and dwell previews — 2026-11-16

Unapproved `fss-event watch --stream-watch`, `--stream-dwell` and short dwell
analyses now use the sealed retained source while capture owns the publisher.
Whole-recording scans retain persistent foreground, tracking and temporal state,
their native MJPEG/AVC/HEVC paths, existing detector/class-advice scope and
whole-scan resource limits. Shared preparation and rendering keep preview and
publishing report identities aligned.

All modes buffer their complete report until final source, capsule, privacy,
authority, snapshot metadata and registered-payload validation succeeds.
Aggregate immutable-read budgets include these checks in addition to existing
scan budgets. Quiet scans and health-degraded historical diagnostics receive
the same custody validation. The new diagnostic source check allows those
findings to be displayed; the original health gates for class advice and event
publication remain strict. Approval, retention and incremental checkpoints keep
the exclusive publisher. Short dwell still refuses health screening.

Short-dwell previews verify any already-published current event through its
canonical payload and full revision lineage. Late current-event damage cannot
be accepted from a matching ledger witness alone. The original concrete
publication-time status check remains unchanged.

Four new CLI temporal contracts cover active-writer short/whole dwell and
whole-watch report parity, MJPEG candidates beyond frame 128, AVC/HEVC paths,
degraded diagnostics, exact final-read budgets, cancellation and late quiet
capsule/source damage. Parser coverage retains mutation/checkpoint exclusion.
A native dwell regression covers already-published parity and current-event
damage; existing long-dwell fusion contracts now cover immutable advice parity,
stale authority and health-strict advice alongside readable diagnostics.
Explicit error conversions in extracted report helpers were corrected during
cross-module review.

Independent source reviews completed. Pinned formatting passed for the native
owners and fusion helpers before a final scan-error compatibility adjustment.
Formatting of that adjustment and the final CLI extension, full changed-crate compilation and these new tests remain unverified: the recovered host
again exhausted shared disk/memory capacity before an isolated Cargo check
could start, then became unavailable. Hosted checks had no completed execution
result when inspected. No release qualification, broad bead closure, dependency
change or weakened acceptance gate is claimed.


## Immutable two-camera corroboration previews — 2026-11-16

Unapproved short `fss-event corroborate` previews now read through the sealed
immutable retained source while an active capture publisher owns the writer lock.
Both cameras share the same snapshot and cumulative byte/read allowance,
including retained calibration adoptions, covariance-aware coverage and final
custody checks. Existing detector, class-advice, visibility, dependency,
health-screening and privacy behavior use the same analysis and rendering
helpers as the publishing owner.

Complete reports remain buffered until both source guards, all supporting
capsules, calibration currency, snapshot metadata and registered payloads pass
final verification. Quiet and health-degraded reports take the same final
custody path. Failed checks, cancellation and exhausted allowances produce no
stdout or new report export. Explicit event/coverage/health retention and
whole-recording corroboration keep their mutation owners; preview limits are
omitted from approval rerun hints.

Six CLI regression contracts cover active-writer MJPEG/AVC/HEVC and screened,
shared-domain and posed report parity; exact aggregate budgets including final
reads; final cancellation; late second-camera source and quiet-capsule damage;
torn-tail refusal without repair; and immutable/mutation routing. Two retained
calibration coverage contracts cover active-writer parity, exact allowance,
snapshot currency and late adoption-payload damage. These new contracts and the
full changed crate graph remain unexecuted because the execution host became
unavailable. Independent source review and pinned-nightly formatting completed;
no release qualification or
broader bead closure is claimed. See
[recorded event workflow](docs/RECORDED_EVENT_WORKFLOW.md).


## Site clock discontinuity invalidation — 2026-11-16

The generic VIT-019 clock correlation now permanently rejects a later wall-clock
reset or monotonic regression even when another field independently violates the
sample format. An oversized chronological bracket remains a retryable refusal;
its unreliable wall reading is not promoted to proof of a discontinuity. A
below-floor wall value inside both conservative drift windows is likewise refused
without falsely declaring a step. No accepted sample refreshes synchronization
age or narrows the original uncertainty.

Four new regression contracts cover these distinctions and subsequent projection,
witness and retry behavior. All 19 site-clock contracts passed in a focused
pinned-nightly harness compiling the actual production module, contract test file
and existing fss-core artifacts. Pinned formatting and whitespace checks passed.
The complete Cargo integration and qualification lanes did not finish before the
execution host became unavailable. The native SynchronizedClock wrapper already
failed closed on every sampling error; this repairs the generic correlation
owner, not a demonstrated native capture bypass. VIT-019 remains open for its
broader acceptance contract.


## Immutable recorded watch previews — 2026-11-16

Unapproved short `fss-event watch` entry previews now use the sealed immutable
retained source owner, allowing analysis while the capture publisher remains
open. Native detection, tracking, detector cascade, class advice, current privacy
masks and optional sensor-health screening retain their existing analysis and
report contracts. Approval, retention, dwell and incremental work retain their
existing mutation owners.

One nonrenewing byte/read allowance includes source metadata, original payloads
and final verification. Complete reports remain buffered until source/capsule,
privacy, snapshot and authority checks succeed. A concurrent authority commit,
damaged quiet supporting capsule, cancellation or exhausted allowance releases no
report or export; an authority change requires retry at a stable committed head.
No recovery, standing watch or new effect authority is introduced. See
[recorded event workflow](docs/RECORDED_EVENT_WORKFLOW.md).

Six regression contracts cover native MJPEG/AVC/HEVC and screened-report parity
with an open writer, exact final-read budgets, final cancellation, late source or
quiet-capsule damage, torn journal tails and mutation routing. Independent source
review and pinned-nightly formatting passed. Full library/CLI compilation and
these tests remain unexecuted because unchanged pinned `asupersync 0.5.0` was
SIGKILLed during both test builds and metadata-only checks before reaching the
changed owners. This is implementation progress, not release qualification or
closure of the broader event/runtime beads.


## Retained Matroska selection and review output — 2026-11-16

Retained AVC/HEVC MKV/WebM files now enter the existing `fss-file select-movie`
and `export-movie` paths. Queries use exact nanoseconds, with explicit durations,
signed timestamps, reordered presentation, declared gaps and bounded decode
prerequisites. Missing or unsupported timing refuses selection while preserving
the previous ordinal import/extraction admission. Complete original-source
hashing, every retained sample range/digest and truncated-tail omissions are
checked before selection; immutable reads retain their original cumulative
allowance through final validation. Native RTSP origins remain MP4-only.

Full-width Matroska track identifiers enter the versioned
`fss.file_movie_output.v2` lineage. Historical imports and v1 receipts retain
their identities. Screened grayscale review output reuses the existing native
decoders and output owners; movie-timed Matroska preserves clipped intervals and
holes without creating replacement pictures. Matroska HEVC decode spans retain the
preceding IDR across CRA to recover selected leading pictures; a BLA breaks that
reference chain. The separate `select-matroska` metadata command retains its
duration-provenance and unresolved-interval profile. See
[retained movie selection](docs/RETAINED_MOVIE_SELECTION.md).

**Verification:** the exact pinned nightly's locked offline container and packet
suites passed on the integrated source: 812 tests passed, none failed and five
existing external-oracle cases remained ignored. This includes 152 container unit
tests (18 strict movie-selection and all 10 metadata-selection contracts), all 14
movie-output tests and all seven native RTSP movie-timeline regressions. Four new
production-component Matroska contracts check retained independent I420 hashes,
exact selected pixels and timed output bytes, including the HEVC leading picture
decoded from its earlier IDR. These component tests do not authenticate
retained custody or qualify CLI execution. The retained/CLI integration tests are
authored but unexecuted: both test compilation and metadata-only checking were
SIGKILLed inside pinned `asupersync 0.5.0` before reaching those owners. Allocator
and single-frontend diagnostic retries did not remove that resource blocker.
No dependency, feature, compiler pin or qualification gate changed. Broad
FSS-068, VIT-008 and VIT-023 acceptance remains open.

Pinned formatting and changed-file manifest hashes pass. The repository-wide
layered manifest audit still fails existing drift; comparison with published
main found no introduced findings (3,395 remain, versus 3,401 at the baseline).

## Larger and multidimensional ONNX Gather — 2026-11-16

Static F32 Gather now accepts bounded embedded INT64 index tensors from scalars
through rank eight, with a resulting native rank of at most eight. The output
replaces the selected data axis with the complete index shape, preserving negative
indices, repetitions, permutations and exact F32 sample bits. Consecutive ascending
indices coalesce into Slice runs; a contiguous 4,096-index selection needs one
Slice. The ordinary aggregate byte/node/tensor/work limits bound larger inputs
and helper expansion. Scalar/vector graph bytes remain unchanged.

Widening embedded index parsing does not widen ordinary shape programs:
their scalar/vector and eight-value bounds remain explicit, including Shape and
ConstantOfShape guards. Eight authored cases exercise both production executors,
real graph/Safetensors reload, all admitted index layouts, a Gather-to-vector-MatMul
projection, exact legacy graphs, 257/511-input native Concats, node/byte limits and
cancellation. The focused ONNX check script also runs existing Model IR library
tests to detect regressions in the shared constant/control parser.

Independent source review completed. Expanded Gather and the later tiled kernel
remain unexecuted at this checkpoint; the 88-test hosted success recorded below
belongs to the earlier vector-only commit. No release or model-quality claim is
made. See [ONNX import](docs/onnx_import.md#static-attention-selection-and-pooled-features)
and the [session handoff](docs/SESSION_HANDOFF_2026-11-16_MODEL_MEDIA.json).
FSS-139 (`fss-x4a.14.10`) remains open pending broader acceptance.

## Retained Matroska presentation selection — 2026-11-16

The native Matroska parser, retained source reader and `fss-file select-matroska`
now provide bounded selection by half-open Segment presentation nanoseconds for
AVC/HEVC originals. Results preserve exact source frame indices/ranges, display
order, duration provenance, gaps, unknown final ends and required coding-order
preroll. BlockDuration and DefaultDuration retain their distinct units; absent
final duration stays unresolved. Capture time and continuity claims are unchanged.

The retained path admits and authenticates the entire original, reparses its
selected track, verifies every retained frame index/range/digest, then revalidates
completion/root custody before release. The command uses the immutable reader
alongside an active writer, shares cumulative read limits and buffers the complete
report so refusals publish no success-looking rows or optional manifest export.

Independent source review caught a concrete HEVC CRA/leading-RASL dependency
problem in the checked-in fixture. The implemented correction keeps the earlier
IDR across CRA, admits HEVC IDR types 19/20 as starts, and refuses a BLA chain until
a later IDR. An exact fixture regression requires samples 0–5 to recover the
leading picture at 728 ms; a CRC-resealed BLA mutation exercises refusal.

Twenty-one authored tests cover native timing/dependencies, retained index/custody
checks and CLI behavior, including path deletion, an active writer, exact limits,
source/history loss and cancellation. Source/API review completed. The later
integrated native run passed all 10 metadata-selection tests; the retained and
CLI tests remain uncompiled and unexecuted because the pinned Asupersync dependency
was killed during compilation. The hosted ONNX evidence below applies only to its
identified earlier commit. See
[retained Matroska selection](docs/RETAINED_MATROSKA_SELECTION.md) for usage and
test commands. Broad media/container qualification remains open.

## Tiled broadcast MatMul — 2026-11-16

The optimized CPU executor now prepares nonempty F32 MatMul as bounded 4-by-8
output tiles, covering runtime attention operands and broadcast batch dimensions.
Each output retains the scalar reduction order and initial positive zero; odd
tails perform no synthetic padding arithmetic. Shape products are checked,
cancellation reaches long reductions, and the extra 128-byte accumulator payload
is included in scratch accounting. Empty geometries retain the scalar path.
The kernel's source and tile geometry participate in implementation identity.

Eight authored regression tests and one ignored same-binary timing experiment
are included in the existing production-source attention execution target.
Independent source review found no blocking defect. Changed-code compilation,
execution, rustfmt and performance measurement remain blocked by the unavailable
runner; the earlier baseline check does not cover this implementation. No
speedup or qualification is claimed. See
[bounded tiled MatMul](docs/OPTIMIZED_MATMUL.md) for exact contracts and commands.
FSS-142 (`fss-x4a.14.13`) and FSS-139 (`fss-x4a.14.10`) remain open.

## ONNX vector MatMul — 2026-11-16

The static F32 ONNX importer now accepts vector/vector dot products,
vector/matrix products and matrix/vector products, including a vector broadcast
across matrix batches through rank eight. Exact Reshape promotion/removal uses
the existing native MatMul; a dot product produces a scalar and pre-existing
singleton dimensions remain intact. Already admitted matrix/matrix graphs keep
their canonical nodes and bytes. No operator IDs, native graph encoding,
parameter values, dependencies or activation policy changed.

The new lowering shares aggregate node/name/tensor/work admission, reserved-name
collision handling and cancellation. Its source participates in the importer
implementation identity. Six authored regression tests exercise both production
executors, independent ordered arithmetic, actual canonical/Safetensors reload,
constant operands, legacy graph bytes, malformed inputs, exact limits and every
import cancellation checkpoint. See [ONNX import](docs/onnx_import.md#vector-matmul).

**Observed verification:** supplementary GitHub Actions
[run 43786125301](https://github.com/Dicklesworthstone/franken_surveillance_system/actions/runs/43786125301)
tested vector checkpoint `dab0ce3b11e4e960e1d13dbba7f116ce598d3b4c` on the
pinned nightly. The complete attention/import target passed 88 tests, including
all six new vector cases; ONNX package import passed 19, ONNX CLI passed 14,
and native ONNX import execution passed 12. The broader Rust qualification step
failed its policy prerequisites (existing dependency, registry/schema, domain and
documentation drift), and the complete Model IR package step was skipped.
These results do not cover later tiled-kernel, Gather or Matroska changes and do
not establish local DSR/release qualification.

The local baseline library check had passed before edits. Local test compilation
was then killed for memory use and the execution environment became unavailable;
hosted feedback supplies the scoped execution evidence above.

```sh
cargo +nightly-2026-08-31 test --locked --offline -p fss-model-ir --test onnx_attention_execution matmul_vectors
```

This is implementation progress under FSS-139 (`fss-x4a.14.10`) and the frozen
operator contract FSS-137 (`fss-x4a.14.8`), not closure or release qualification.
The pre-existing local qualification failures and broader model/exporter corpus
remain open.

## Operator MPEG-TS import command — 2026-11-15

`fss-file import-ts` now exposes the finite native transport import through the
existing local operator owner. Explicit program/PID selection, independent parser
ceilings and one cancellable cumulative work allowance are available. The command
reopens retained custody, compares it to the receipt and verifies original plus
reconstructed bytes before publishing any successful report or manifest export.
The returned import identity enters existing verification, decode and event paths;
PES media time remains untrusted and the report counts access units, not frames.

Six focused command contracts were authored for AVC/HEVC dispatch, exact retry,
cold verification, bounds, native OS paths and output/export refusal on damaged
originals or final cancellation. All 25 new contracts across this session remain
uncompiled/unexecuted because the executor is unavailable. Source reviews and
blob-content checks passed; supplementary Actions supplied no passing execution
result. Broad beads and qualification gates remain open. See
[operator workflow](docs/FILE_IMPORT_WORKFLOW.md) and the
[engineering handoff](docs/SESSION_HANDOFF_2026-11-15_TS_EFFECT_INTEGRATION.json).

## Native retained MPEG-TS import — 2026-11-15

The new `ingest::mpeg_ts_import` backend connects finite MPEG-TS extraction to the
existing retained AVC/HEVC split and decode owners. It preserves complete original
transport chunks, extraction policy/mappings and native capsule authority in one
root-last publication. Retained readers replay the original before returning
reconstructed ranges; exact retry preserves visible custody and refuses loose-file
repair of damaged published evidence. Footage queries recognize the explicit
`ADP-MPEGTS-FILE-001` origin. Capture stays unknown or an operator assumption.

Original and reconstructed streams are independently capped at 64 MiB. One native
work owner reserves requested file I/O before reading and carries conservative
pass/preparation/publication debits throughout. Five real AVC/HEVC retained-import
contracts were authored, covering restart/decode, damaged originals/proof,
partitioned resume/deletion closure, limits/cancellation and capture identity.
They remain uncompiled/unexecuted during the executor outage. Independent source
reviews found no blocker; no broad media bead or release gate is closed.

## Live session admission at the alert boundary — 2026-11-15

A held planning context now resamples its original runtime clock before effect
preparation and at native commit/send admission, including the checkpoint after
source validation. Regression, uncertain time, clock-mode/root drift, cancellation
and exact-boundary expiry refuse new work; expiry is durably pinned. Live session
expiry narrows the network deadline without extending the original authority or
preventing its separately bounded receipt/custody cleanup. Existing committed or
indeterminate operations retain their no-resend behavior.

Four real-journal contracts and three native-owner contracts were added. They
remain uncompiled and unexecuted because the execution environment is unavailable;
independent source review is not runtime qualification. This advances the held
session/effect seam of `fss-x4a.24.3`, `fss-x4a.24.4` and `fss-x4a.24.20`; those
broad beads remain open. No live device or external webhook was exercised.

## Compact MPEG-TS extraction provenance — 2026-11-15

The finite native AVC/HEVC transport parser now retains its exact selection and
resource policy and can produce a canonical `TsExtractionReceipt`. The bounded
receipt commits to complete original and elementary bytes plus every PES timestamp
and original-byte mapping. Source verification reconstructs the extraction under
intersected current/historical limits and withholds results on corruption or
cancellation. No media timing or continuity claim is strengthened.

Seven focused contracts were authored, but the execution environment became
unavailable before these changes could be compiled or tested. The 117 container
and 50 packet passing tests recorded earlier in this session apply to the unchanged
baseline only. Current supplementary GitHub workflows are queued/pending, with no
new execution evidence. This is a source implementation checkpoint; broad beads,
media gates and release qualification remain open. See [receipt contract and
verification commands](docs/MPEG_TS_RECEIPTS.md).

## Immutable operator inspection during active ingest — 2026-11-15

The native investigation and retention paths now share the existing sealed retained-source
owner instead of requiring the publisher. Inspection can coexist with active ingest without
creating missing stores, taking the writer lock, recovering journal tails or reconciling effects.
The changes address concrete gaps found after reading the comprehensive plan and VIT beads;
they do not close the broad footage-plane or site-recorder requirements.

| Operator path | Functional change |
| --- | --- |
| `fss-file inspect`, `verify`, `extract` | Bounded acquisition/origin metadata and selected source reads; complete report and exports withheld until final custody validation. |
| `fss-file query-replay-utc` | Immutable AVC/HEVC recorder-time queries with native query/index/report identities preserved. |
| `fss-file select-movie` | Source-verified MP4/MOV interval selection during ingest, preserving exact presentation/edit/gap/decode-range semantics and final output withholding. |
| `fss-infer sentinel-read` | New direct inspection of saved whole-recording reports, exact saved-JSON export, child handles and explicit numerical replay compatibility. |
| `fss-infer sentinel-replay` | Immutable JPEG/AVC/HEVC source custody through replay; exact saved numerical profiles enforced before model execution. |
| `fss-event delete policy-show`, `fss-hold list`, `due` | Reuse native policy/hold history validators, including superseded records and impact plans, with final verification even for empty/filtered results. |
| `fss-export show` | Verify committed redacted export custody during ingest without requiring original media or model payloads. |

One nonrenewing aggregate byte/read-attempt allowance covers metadata, selected payloads and
final rereads. Existing source, codec and computation ceilings remain independent. Wrong site,
missing custody, damaged journals, cancellation and final authority changes refuse complete
results. Original source identities, saved report bytes, codec/kernel profiles and mutation
approval paths remain intact. Historical sentinel generations round-trip unchanged for custody
inspection; unsupported generations refuse numerical replay rather than substitute current ones.
Final validation is a bounded observation, not an atomic filesystem snapshot or a lease.

New native contracts exercise writer-held/cold parity, exact versus one-less aggregate budgets,
no writes or partial output on custody refusal, historical profile binding, late payload/root/head
changes, unavailable raw media, privacy drift and cancellation. Existing AVC/HEVC and real-process
contracts were extended. Pinned formatting, changed-diff checks, fixture Python syntax and
independent source/API review passed. **Native type-check and runtime verification remain
blocked:** exact locked dependencies were provisioned, but initial single-job test/check attempts
were killed in unchanged `fss-core`. A serial-frontend check with allocator memory settings passed that
stage and was then SIGKILLed compiling unchanged `asupersync` 0.5.0 before edited crates (exit
101; 347.60 seconds; peak child RSS 1,373,400 KiB). No dependency pins, release gates or numerical
profiles were weakened, and no native test pass or release qualification is claimed.

See [file reads](docs/FILE_IMPORT_WORKFLOW.md), [movie selection](docs/RETAINED_MOVIE_SELECTION.md),
[saved sentinel reports](docs/LONG_RECORDING_SENTINEL.md),
[retention inspection](docs/retention_cleanup.md), [holds](docs/EVIDENCE_HOLDS.md), and
[redacted exports](docs/EVIDENCE_EXPORT.md). The
[typed handoff](docs/SESSION_HANDOFF_2026-11-15_IMMUTABLE_OPERATOR_READS.json) records exact commits,
validation attempts, the corrected empty-journal allowance assumption and remaining commands.
Always-on `site run/status` still has the separate undecided VIT-D7 standing-capture doctrine;
this work grants no standing capture or automatic retention/effect authority.

## Native recorder UTC reads during active ingest — 2026-11-15

`fss-file query-replay-utc` now uses the same sealed immutable custody boundary as
canonical retained queries. The native command can inspect imported AVC/HEVC recorder
history while the publisher is open, without creating directories, acquiring a
writer lock, repairing journals or reconciling effects. One explicit nonrenewing
byte/read-attempt allowance covers metadata, proofs, originals and final revalidation;
the existing cooperative timeout covers native reads. Native query/index/report/row
identities are unchanged. The wrapper adds consumed read work and `deployment_mutated=false`.

The process contracts now cover writer-held AVC/HEVC parity, exact aggregate allowance
success versus one-byte/read short refusal, and both torn journal tails remaining
untouched with empty stdout. Parser tests preserve native query identity under changed
read limits. Pinned formatting, scoped diff checks and source/API review passed.
Native test execution is pending: after exact locked dependency provisioning on the
workspace filesystem, a single-job test build and lower-memory `cargo check` were
both killed by the host (SIGKILL) in unchanged `fss-core`, before checking these files.
No native runtime pass or release qualification is inferred. See
[retained recorder UTC queries](docs/RETAINED_RECORDER_TIMESTAMP_QUERY.md).

## Live session admission clocks — 2026-11-15

The live `fss`, `fss-mcp` and retained-session `fss-event` entry points now supply
an explicit host-owned clock to the deployment session owner. `SessionContext`
keeps that capability attached to nested operations; ordinary path-based APIs
retain deterministic evidence-time replay. Agent requests cannot set current time.
Live observations use Unix nanoseconds, reject unavailable/negative/regressing
time and retain the existing durable watermark across commands and restart.

Quiet expiry no longer depends on a new evidence record. Admission persists the
clock/expiry transition before refusing an expired session, including refusals
from orientation, learning inspection and native continuations. Exact opening
retries and cold recovery preserve the original mission, lease, narrowed grants
and cumulative token spend. Relative case deadlines and claim leases reuse their
original opening on exact retries, including after progress. New live feedback
uses admission time and retains its original creation time on retry, so review
cases over historical evidence do not begin already expired. Delayed handoff
publication/resume and approved cancellation recheck time without renewing authority.

Durable follow samples time again after an unlocked wait and before disclosure.
Native supervision/probe composition checks session and case deadlines at the
final boundaries while preserving exact native receipt/citation adjacency and
already charged attempts. Sealed reads keep the captured proof root until the
final durable charge; requests cannot select this internal mode. Historical
evidence timestamps and receipt identities remain separate from live admission.
Live session reads may checkpoint the private clock, so MCP discovery and docs
now describe that write accurately without implying workspace or evidence changes.

Twenty-two focused contracts were authored: eight native lifecycle/cancellation,
three live dispatcher, two host-clock and nine advanced follow/supervision/probe
cases. Existing CLI/MCP contracts were adapted to the live clock domain. Pinned
nightly-2026-08-31 formatting, scoped whitespace checks and independent source
review passed. **Compilation and these session tests remain unverified.** Both
exact locked Cargo attempts stopped with SIGKILL in unchanged `asupersync 0.5.0`
before reaching the changed reference/CLI crates, including the one-job serial
frontend/no-MIR-optimization retry. No dependency, feature, toolchain or gate was
changed to bypass that failure. This is a source implementation increment, not
completed FSS-203/FSS-204 or release qualification. Required follow-up commands
and compatibility boundaries are retained in [session persistence](docs/reference_session_persistence.md#live-admission-time-and-deterministic-replay)
and the [engineering handoff](docs/SESSION_HANDOFF_2026-11-15_MEDIA_MODEL_SESSION.json).

## ONNX opset 17 and native LayerNormalization — 2026-11-15

The native importer now accepts explicit closed default-domain opset 13 and 17
profiles. Opset 17 admits inference BatchNormalization `training_mode=0`,
Reshape `allowzero=0`, bounded static Shape `start`/`end` slicing and
LayerNormalization. Other versions, unknown schema attributes, training behavior,
literal-zero reshaping and unsupported operators still refuse.

LayerNormalization lowers to the existing Model IR v2 arithmetic/layout owners.
It preserves ordered F32 population means, centered squares, epsilon addition,
square root, a separately rounded reciprocal, normalization multiplication and
affine operations. It does not substitute native LayerNorm's F64 statistics.
Static positive F32 ranks one through eight, trailing/negative axes, runtime or
constant Scale/bias and omitted optional arguments are supported. Requested
statistics outputs and other stash precision modes remain outside the profile.
The 11–16-node expansion preflights four shared constants, all tensor/name/node
limits and parameter bytes, with work/cancellation checks throughout.

Existing admitted opset-13 canonical graphs and parameter payloads retain their
behavior. Safetensors metadata still binds the exact source digest and importer
identity; the identity includes both new implementation modules. No dependency,
frozen operator ID or wire-format change is introduced.

Pinned nightly-2026-08-31 direct production component builds passed, followed by
all 34 normalization/executor tests, 22 model-IR library tests and 15 artifact-export
tests. The normalization suite includes ten new opset-17 contracts covering both
executors, artifact reload, F32 precision/order, broadcasting, versioned attributes,
Shape slicing, exact limits, cancellation and generated-name collisions. Pinned
formatting and scoped whitespace checks passed. Full Cargo/workspace qualification
and arbitrary trained-model compatibility are not inferred. See
[ONNX import](docs/onnx_import.md#opset-17-and-layernormalization).

## Bounded Matroska initialization parameter probing — 2026-11-15

The FSS-053 implementation extends `fss-probe --parameters` and the borrowed
native parameter API to Matroska AVC/HEVC initialization metadata. The prefix walk
reuses the existing EBML header, track-selection, CRC and codec-private record
owners, then the existing native AVC/HEVC parameter parsers. Results retain exact
original parameter spans, coded/cropped geometry and a full-width Matroska track
number. Existing Annex-B and MP4 output formats remain unchanged.

The operation enforces independent prefix, element, track, NAL and geometry bounds,
cancellation checkpoints, and explicit refusals for incomplete input, malformed
parsed metadata, competing video tracks, unsupported transforms and corrupt
metadata checksums. It inspects the first complete Tracks element; later media,
timing, configuration changes, container display transforms and retained-source
custody remain outside this operation's claim.

The pinned nightly-2026-08-31 compiled the actual core, packet and container
libraries and both affected unit-test targets directly with Rust 2024 `rustc`.
All 117 container tests and all 16 `fss-probe` tests passed, including 12 new
Matroska contracts and the existing MP4/Annex-B/demux regressions. A separately
compiled `fss-probe` binary also passed 15 subprocess checks over retained AVC,
HEVC and unknown-size live Matroska fixtures, covering successful metadata, exact
prefix boundaries, short observed EOF and byte/NAL exhaustion. Pinned formatting
and scoped whitespace checks passed. These component results do not establish
full Cargo/workspace CI or release qualification. FSS-053 and the media
qualification gates remain open. See [media probing](docs/MEDIA_PROBE.md).

## Explicitly approved event metadata in alerts — 2026-11-14

Native webhook alerts now admit an explicit `event-metadata-v1` disclosure
profile, selected through `fss-event alert`, canonical `fss plan` or the MCP plan
mapping. A separate nonzero SHA-256 metadata-disclosure approval is required.
The default `references-v1` preserves its exact legacy route and HTTP request
bytes; irrelevant, absent, unknown or invalid profile/approval combinations refuse.

Rich requests derive only from the exact verified canonical event revision. They
carry event identity/classification/lifecycle, exact decimal-string declared times,
zones, uncertainty, declared probability/calibration, supporting/counterevidence
counts and revision-local integrity reports. Decision and policy digests retain
their algorithm tags. Current health remains unknown and physical truth is not
claimed. Complete escaping and the existing 4096-byte whole-request ceiling apply;
overflow refuses without truncating uncertainty, zones or counterevidence.

Both CLI paths preview the complete request before durable preparation. Profile
and approval bind the route/channel and existing operation, idempotency, plan and
dispatch approvals. Rich plans use strict canonical `fss.reference_agent_plan.v2`
records; reference plans retain byte-identical v1 records and identity. Recovery,
backup descriptions and commit retain the approved profile. Existing live authority,
source-health, retained-wire, indeterminate retry and no-resend rules still apply.

The pinned nightly executed 22 unique tests from actual production pure modules:
nine disclosure, four identity/approval and nine durable-record tests. Frozen
legacy HTTP/route/operation/approval/record vectors, exact output bounds, hostile
text, tagged digests, canonical corruption, strict v2 recovery and indeterminate
retries passed. An actual generated rich request also passed the closed JSON
schema, including Blake3 metadata and timestamps beyond JavaScript integer precision;
wrong-profile and unknown-field projections refused. The actual MCP plan schema
accepted three valid selections and refused six invalid combinations. Both new
digest domains pass repository registration policy, raising the registry to 876.

Full CLI/MCP and loopback/recovery suites have expanded assertions for both
profiles, but remain unrun because the earlier dependency build stopped in unchanged
Asupersync with SIGKILL. Pure execution and source review do not establish complete
runtime compilation, delivery or release qualification. See
[alert disclosure profiles](docs/ALERT_DISCLOSURE_PROFILES.md).

## Source-independent recording export verification — 2026-11-14

The FSS-135 / INV-075 recording reconstruction path now exposes
`fss-archive verify-export` for an independently copied whole-window export. The
caller supplies a trusted `COMPLETE.json` digest, codec and complete recording/clock
scope. Dispatch enters this read-only path before opening an archive writer or
privacy deployment; the original archive is not required and no files are changed.

Strict bounded parsing verifies the pinned completion, exact generated inventory,
role-ordered hashes and lengths, canonical manifests, source/index/media bindings
through the existing native AVC/HEVC recording verifiers, and byte-exact playback
concatenation. A dedicated 4 MiB report parser preserves the exporter's advertised
limit without widening ordinary control inputs. Empty and gapped selections remain
explicitly unindexed; completion never establishes footage coverage or absence.

Linux/procfs reads are anchored to held directory handles. No-follow/nonblocking
opens, file and directory identities, exact inventory, cumulative read/I/O limits
and cancellation/deadline checks cover initial reads and final rereads. The optional
pending completion may be a transported byte-identical copy. REQUEST.json remains
a separately reported, consistency-checked observation: existing completion v1 does
not bind its exact bytes. Success grants no current disclosure authority, original
catalog completeness, decoded-picture, atomic-filesystem or future-custody claim.

All 14 tests of the actual production bundle module passed against real `fss-core`
and `nix` dependencies on the pinned nightly, and both new actual-core parser tests
passed. Independent source/API review, pinned formatting and scoped diff checks
passed. Five normal full CLI/native composition regressions were added, including
AVC and HEVC copies verified after original-archive removal and a hash-consistent
codec relabeling refusal, but they remain unrun: the earlier full build stopped in
Asupersync with SIGKILL before changed crates. No full CLI compilation or release
qualification is claimed. See [export verification](docs/ARCHIVE_EXPORT_VERIFICATION.md).

## Native MP4 initialization parameter probing — 2026-11-14

FSS-053 now extends `fss-probe --parameters` and the borrowed native parameter API
to MP4 initialization metadata. A bounded box walk admits one complete `moov`
with exactly one supported `avc1` or `hvc1` video configuration, reusing the
demux owner's `avcC`/`hvcC` record grammar and the packet owner's AVC/HEVC parsers.
Results identify the actual container and track, coded/cropped dimensions,
component depth, profile/level indicators and original parameter-set byte ranges.
The existing Annex-B CLI line remains compatible.

Ordinary, extended and explicitly terminated top-level boxes are bounded by the
same 4096-byte prefix, with independent box/track/NAL/geometry ceilings and
cancellation checkpoints. Incomplete input, exhausted allowance, malformed complete
records, conflicting tracks/configurations, encrypted entries and unsupported
in-band configurations have explicit refusal outcomes. Configuration-record
profile/chroma/depth declarations must agree with the admitted native parameter
tuple. A complete initialization can succeed before following media bytes without
seeking to a late `moov`, decoding samples or certifying later configuration,
timing, full codec conformance, continuity or retained-source custody.

All 84 production container unit tests passed, including 34 probe tests with
12 new MP4 regressions; all 15 tests compiled from the exact `fss-probe.rs` passed,
including two new MP4 command cases. The pinned nightly compiled the actual
`fss-core`, `fss-packet` and `fss-container` libraries directly with `rustc`, then
the exact production crate/binary test roots. No substitute modules or mocked
dependencies were used. Independent source review, pinned formatting and diff
checks passed. This is component execution evidence; full Cargo/workspace and
DSR release qualification remain unverified. See [media probing](docs/MEDIA_PROBE.md).

## Bounded native media parameter probing — 2026-11-14

FSS-053 now exposes an explicit Annex-B configuration-prefix probe through
`fss_container::probe::parameters` and `fss-probe --parameters`. It uses the
existing packet-owned AVC and HEVC parsers to return the first complete admitted
SPS/PPS or VPS/SPS/PPS tuple, coded and cropped dimensions, component depth,
profile/level indicators, exact borrowed source ranges and inspection counts.

Byte, NAL-count and geometry limits are independent; cancellation checkpoints
withhold incomplete work. Exhausting a byte allowance never impersonates observed
EOF. Conflicting tuples, malformed syntax, unsupported syntax, incomplete input
and exhausted limits retain distinct refusal outcomes. AVC/HEVC header aliases
cannot manufacture a codec declaration before a coherent parameter tuple exists.
HEVC retains its native configuration-prefix scope; this does not certify decoding,
full parameter conformance, timing, continuity or retained-source custody.

Family recognition now obeys its complete byte allowance, including the MPEG-TS
sync byte at offset 188, and its default window includes both required sync bytes.
Extended-size ISO-BMFF headers use the correct major-brand offset; independent
contradictory signatures refuse. The CLI accumulates bounded short reads, handles
interrupted input with a retry ceiling, rejects invalid/repeated policies, escapes
untrusted brand bytes and returns an error when output fails.

The original focused selection contains 22 container probe tests and 13 CLI tests,
including retained AVC/HEVC fixtures, exact budgets/source ranges, EOF, cancellation,
syntax and geometry refusals, codec-header ambiguity and I/O failures. These tests
now pass as part of the larger direct-production-source native suites documented
above. Independent source review and pinned-nightly formatting also passed. Full
Cargo/workspace verification remains blocked: the earlier provider test build and
single-job object/container type check stopped when the unchanged Asupersync 0.5.0
dependency compiler received SIGKILL. `scripts/check_media_probe.sh` selects these
contracts early in the existing supplementary pinned-nightly workflow.
FSS-053 generation/custody integration and QL-MEDIA-001, TEST-MEDIA-MALFORMED-001
and GATE-040 remain open. See [bounded media probing](docs/MEDIA_PROBE.md).

## Canonical provider roots and transitive custody — 2026-11-14

The FSS-061 in-memory object-store provider now activates only retained, durable
canonical `ObjectManifest` bytes whose exact unique children match the caller's
request. Activation rechecks every object in the declared, registered manifest
closure before publishing a binding. Arbitrary root aliases, substituted child
sets, missing metadata and corrupt or non-durable custody fail without publication.

Active roots protect their own payloads and all registered descendants from
retirement. Immutable manifest bindings survive deactivation, so turning off an
intermediate root cannot release evidence still needed by an active ancestor.
Never-activated manifest-shaped bytes remain opaque, preserving the underlying
custody owner's explicit-registration semantics. Graph walks are iterative and
deduplicate shared identities within the configured object/manifest bounds.
Successful manifest retirement releases its graph metadata after recording the
terminal state and custody tombstone; deactivation alone preserves live edges.

Retirement now checks provider membership and a separately retained, verified
deletion witness before changing custody. A refused deletion cannot make staged
bytes readable or delete an object unknown to the provider. Retrievability also
requires the provider's own visible-state admission, even when the supplied
custody store already contains verified bytes.

The existing provider/property and conformance suites now use real canonical
manifest objects, and 15 new regressions cover exact bindings, nested pins,
late registration, cold custody input, corruption and refusal atomicity. The
registered v2 oracle identity also binds early refusal verdicts and observed
object states; different partial admissions cannot share a fixed failure digest.
Independent source review and pinned-nightly formatting passed. Native compilation
and test execution remain unverified: both the test build and a single-job type
check stopped when the Asupersync 0.5.0 dependency compiler received SIGKILL. The
repository-owned `scripts/check_provider_custody.sh` selects these contracts early
in the existing supplementary pinned-nightly workflow. This remains a reference
provider change, not production storage, replication or release qualification.

Two focused digest-registry Python regressions passed, and the new oracle domain
is admitted by the repository's domain-registration policy. The two broader schema
constitution tests still fail on the same 96 findings reproduced at the unchanged
baseline; the added domain introduces no new finding. That increment raised the
registry to 874 digest domains. No full repository qualification is claimed.

## Full localization inspection coexists with active ingest — 2026-11-14

`fss-file read-localization` now routes directly to immutable retained custody
before creating a writable deployment owner. Operators can inspect and export
an exact retained localization receipt while ingest keeps its publisher open.
All three caller pins, canonical recipe/receipt source bindings, current privacy,
complete twin/atlas payload custody and exact publication closure remain required.
Missing original media or luma can leave inspection available; missing or corrupt
archives cannot. Native perception remains the separate explicit
`verify-localization` path.

One default/hard 256 MiB / 65536-read allowance covers opening history, package
and archive reads and final protected-metadata, payload, publication and authority
rereads. Read-only `--max-read-bytes` / `--max-read-objects` narrow it; neither is
accepted on the perception path. The existing independent geometry reservation
is unchanged. Native metadata traversal now refuses beyond 65536 objects,
batches or closure digests. Complete status is buffered, and private create-only
outside-deployment receipt export follows final validation within a cooperative
60-second deadline. No writer lock, initialization, recovery, source decoding,
calibration adoption or coverage claim is introduced.

Eight native immutable contracts and four real CLI process contracts cover
live writers, all native outcomes, missing media versus mandatory archives,
exact final-read allowances, current privacy, cancellation, payload/publication/
authority drift, torn journals, wrong pins and create-only exports. The shared
fixture's `ImageIdentity` import was corrected to its public owner module.
Pinned formatting and independent source/API review passed; native runtime
execution remains pending in the focused supplementary workflow. See
[full localization inspection](docs/retained_localization.md).

## Canonical retained-localization discovery — 2026-11-14

`fss query --target localizations`, MCP `query` and the shared native
`agent_localizations::query_localizations` now discover completed native
recorded-localization packages through the canonical AOP-005 query plan and
immutable retained-source owner. Exact sensor, stream, import and twin filters
apply only after verification of the complete bounded index. Native continuation
binds the index, full authority/effect prefix, principal, predicates, page size
and all read/snapshot limits. Existing publication and receipt formats remain
unchanged; authority root-reachability records are not recast as cognition reports.

The owner verifies canonical recipe bytes, receipt source/parameter bindings,
exact publication and source custody, current privacy and deletion restrictions.
Opening history, selected metadata and final payload/publication/head checks
share one nonrenewing byte/read-attempt allowance. It neither opens a writer nor
reads original media, cached pixels or twin/atlas payloads. Source/archive
availability, native replay, adoption, current physical camera calibration,
coverage and absence are explicitly unestablished. All original native outcomes
remain discoverable as receipt metadata without interpreting their pose results.

Twelve genuine-producer native contracts exercise all three outcome classes,
current privacy/tombstones, exact filters and cursors, live-writer/no-recovery
reads, missing replay assets, excluded corrupt metadata, exact final-read
budgets, cancellation and final publication/payload/head drift. Source review
and pinned formatting are complete. Four real-process CLI/MCP contracts add
byte-exact native projection parity, H0-only handles, complete paging/filters,
metadata failures and closed selectors. Standalone/embedded schema parity and
representative valid/invalid schema inputs passed. Native execution is pending
in the focused supplementary workflow, which selects localization checks first.
See [localization discovery](docs/AGENT_LOCALIZATIONS_QUERY.md).

## Confirmed focused execution at `29e61253` — 2026-11-14

[Supplementary run 43623392621](https://github.com/Dicklesworthstone/franken_surveillance_system/actions/runs/43623392621/job/132533823696)
completed all 18 focused invocations successfully: **315 tests passed**, including
73 alert, 14 orientation/read-budget, 22 native long-event replay, 12 source
inventory, seven immutable whole-recording, 11 whole-recording CLI, three source
CLI/MCP and 108 MCP unit tests. The stale-alert and exact-byte regressions below
are resolved in that execution. Repository-owned qualification still stops at
separate registry/dependency/policy findings; this is not release qualification.

## Stale alert cleanup survives regressed dispatch time — 2026-11-14

Reference alert dispatch no longer leaves a superseded prepared operation and
its obligation pending merely because the caller supplied a regressed commit
time or an inverted outcome time. Before allowing the existing monotonic local
cancellation, it proves the exact journal intent/obligation, canonical event
lineage, original precondition and preparation head, readable unfenced authority,
and a later committed revision of the same event. Invalid times still cannot
commit or invoke a provider; current events and altered or malformed plans
retain their unchanged-journal refusal.

The in-memory regression exercises seven altered plans and boundary/extreme
timestamp pairs. The durable regression proves cancellation after preparation
and preservation of both terminal states after cold reopen. These changes are
independently source reviewed and pinned-rustfmt checked. All 73 focused alert
tests passed at `29e61253`, including the previously failing stale cleanup.
Local compilation remains constrained inside Asupersync; hosted results do not
replace repository-owned qualification.

## Exact read allowances and supplementary transport feedback — 2026-11-14

An exhausted payload-byte allowance now still admits a bounded empty or absent
read, with every attempt charged to the original read-count allowance. Positive
payload bytes remain refused, and cancellation or a failed read permanently
poisons the owner. Source inventory and final empty-journal verification no
longer require an artificial unused byte. The existing event-lineage regression
now requires exactly measured bytes, zero remaining byte credit, and independent
one-byte-short and one-read-short finalization refusals.

Hosted feedback for `88e365d` confirms 108 MCP unit tests, 24 explanation CLI
contracts and nine native report-catalog contracts passed. That run also
identified the stale-alert cleanup failure above and an older lineage test that
expected the artificial extra byte; both are addressed and their focused rerun
passed at `29e61253`. This is focused supplementary evidence, not a green
whole-repository or release-qualification claim.

## Whole-recording incident reads coexist with active ingest — 2026-11-14

`fss-event read` now inspects retained long-watch, long-dwell and two-camera
long-corroborated events through the sealed immutable source owner. Operators can
read those incidents and create complete outside-deployment exports while the
writer remains open. The path verifies exact original event lineage, source
capsules, retained analyses/model recipes, current privacy and calibration
adoption, and durable publication child counts without opening a publisher or
running recovery. Native perception remains an explicit separately pinned
`verify` operation.

Opening history, selected custody and final protected-metadata, payload,
publication and head checks share one byte/read-attempt allowance and a
cooperative 60-second deadline. Changed authority, damaged custody, exhausted
allowances or cancellation withhold output and exports. Inspection does not
decode source pixels or upgrade retained findings into current-health, physical
truth, absence or alert claims. Reviewed successor revisions continue to require
their own current-event workflow rather than being replayed as original candidates.

Seven native immutable contracts and real-process CLI regressions cover live
writers, watch/dwell/corroboration, retained trained AVC/HEVC dwell, exact budget
boundaries, final cancellation, payload/publication and authority drift, dirty
journals and exports. They are source reviewed and pinned-rustfmt checked;
all seven immutable native contracts, 22 existing native long-event replay tests
and 11 CLI contracts passed in the focused `29e61253` run. See
[whole-recording inspection](docs/long_event_replay.md).

## Historical health reads coexist with active ingest — 2026-11-14

`fss-event health read` now inspects retained diagnostic metadata through the
sealed immutable source owner without opening a publisher, taking a writer lock
or invoking recovery. Opening metadata, selected receipt reads and final
protected-metadata/custody/authority verification share one nonrenewing read
allowance and cooperative deadline. Complete output and explicit outside-root
exports are withheld on any failure; existing export files are preserved.

Inspection remains metadata-only: damaged original source media can leave a
retained diagnostic readable, with `native_replayed=false` and
`source_and_trace_verified=false`. Historical health findings never become
current-health, tamper, absence or event-verification claims. The separate
`health verify` path retains its exact provenance pin, current privacy checks
and explicit native source/trace replay.

The existing health suites now include immutable reads while the writer remains
open, successful and refused exports, unchanged deployment bytes, exhausted
aggregate allowances, malformed ledger/effect journals and corrupt diagnostic
metadata without repair. These changes received independent source review and
are selected early in the existing supplementary pinned-nightly workflow; Rust
execution for this head is pending while the local environment is unavailable.
No release qualification is claimed.

## Canonical source and stream inventory — 2026-11-14

`fss query --target sources` and the existing MCP `query` tool now expose
retained sensor/stream capsule inventory through one native AOP-005 owner.
Exact optional sensor and stream filters return bounded canonical pages with
capsule/gap/declared-byte counts, all clock bases, declared capture hulls, and
the same historical continuity classification used by operational status.
Whole-deployment deleted/incomplete-import accounting and protected historical
health, uncertainty and obligations remain unfiltered. Representative proof
handles name the actual native capsule family and allow H0 metadata only.
[Source query documentation](docs/AGENT_SOURCES_QUERY.md) describes the request
and its limits.

The complete bounded inventory is verified before filtering or paging. Native
continuations bind the full index, protected diagnostic boundaries, current
authority/effect prefix, principal, filters, page size and every limit. One
nonrenewing metadata allowance covers opening history, capsule reads, complete
protected-metadata rereads and final custody/authority checks. No source media,
publisher lock, recovery or deployment writes are used. Current health, physical
coverage and source-payload availability remain explicitly unknown; empty or
gap-free history cannot establish absence.

Twelve native contracts and three real-process CLI/MCP contracts were added for
status parity, exact filters and continuation, deleted/incomplete custody,
complete-index bounds, absent media, corrupt excluded metadata, changed protected
diagnostics, final authority changes, and aggregate final-read accounting. Closed
MCP selector and schema-parity unit tests were also added. Source review and
JavaScript checks of embedded-schema parity and all eight domain registrations
completed; all 12 native and three real CLI/MCP contracts passed at `29e61253`.
The full MCP unit binary also passed all 108 tests. Pre-existing
registry/policy qualification debt is not claimed resolved, and release
qualification remains repository-owned.

## Native event inspection uses immutable custody — 2026-11-14

Native recorded-luma and detector-package `fss-event read` and both `report`
modes now use the sealed retained-source reader before any writable deployment
owner is opened. Inspection can coexist with a live publisher without acquiring
its lock or invoking journal/layout recovery. The existing exact source,
analysis, event-lineage and provenance checks remain authoritative; publication
validation also checks durable state and the exact child count.

Metadata, retained source payloads, publication records and final rereads share
one nonrenewing allowance. The command accepts `--max-read-bytes` and
`--max-read-objects`, with the same defaults and ceilings as immutable native
inference inspection and a cooperative 60-second deadline. Output and explicit
outside-deployment exports are buffered until protected metadata and final
custody/authority checks pass. This does not change prepare, publish, watch,
corroboration or effect authority.

New and extended native contracts cover inspection while a publisher remains
open, byte-preserving success and refusal, partial ledger/effect-journal tails
without repair, corrupt original custody, aggregate read exhaustion, late
cancellation, final payload rehash, and create-new export behavior. They are
included in the existing pinned-nightly supplementary workflow. These changes
were source reviewed; local compilation was killed in the existing Asupersync
dependency and the execution environment then became unavailable. Execution
results for this head remain pending. Repository-owned DSR qualification and
release claims are unchanged.

## Alert preparation agrees with committed policy — 2026-11-14

Preparation now binds the transient requested action to the exact committed
event policy path used by dispatch. Changing only a caller's action enum cannot
promote a retained Hold decision into a prepared operation and pending
obligation. Existing authority, lifecycle and sensor-integrity veto precedence
is preserved; mismatches refuse before effect-journal writes.

Three new native regressions exercise both in-memory and durable preparation:
committed Hold with a forged PrepareAlert action, transient Hold against a
committed PrepareAlert, and a matching accepted decision with durable replay.
Refusal checks include unchanged authority/effect bytes and zero operations and
obligations. The full alert test module is included in focused native feedback;
execution on this corrected final head remains pending.

## Current-event source-loss explanations — 2026-11-14

AOP-011 now admits a narrowly defined `what_if` through the canonical CLI and
MCP `explain` operation: simultaneous loss of explicitly selected declared
failure domains on one exact current event revision. The new public
`EventCounterfactualRequest` owner connects retained event metadata to the
existing numerical fusion-ablation engine. It preserves the whole source event,
both complete numerical queries, both outcomes, calibration counts and
reconstructed summaries, raw ppm assumptions, policy, and typed WhatIf receipt.
[Operator documentation](docs/AGENT_EVENT_COUNTERFACTUALS.md) provides the exact
request and invocation.

The caller must supply every contributing domain's score. Missing/extra scores,
unknown domains, stale revisions, ambiguous input and synthetic common-cause
collisions refuse. The baseline and projected query both retain a physical
coverage gap and shared calibration/synthetic-sensor dependence; losing a source
does not certify absence. Same-bin score changes still change the request and
explanation identities. This is hypothetical calibrated sensitivity, not replay
of an event's original policy or a physical sensor-identity certificate.

The transport uses one immutable metadata owner through current lineage
verification, complete protected context, snapshot-metadata rereads and final
custody/authority/effect verification. Its shared 256 MiB / 65,536 read-attempt
allowance is not replenished. Complete reversible JSON-pointer rows and current
contradictions, alternatives, residuals and obligations must fit the explicit
view budget and 256 KiB whole-response ceiling, or the payload is withheld.
No media/model payload hydration, session publication, event/policy mutation or
effect is authorized. The owner exposes a shared exact lineage verifier and an
explicit full metadata reread for non-event protected context.

New contracts cover native loss mechanics, complete artifact reconstruction,
CLI/MCP identity, immutable deployment bytes, strict scope/refusal, raw-score
binding, schema discovery parity, and late event/non-event metadata corruption.
[Pinned native feedback at b5b355e](https://github.com/Dicklesworthstone/franken_surveillance_system/actions/runs/43557396430/job/132333229471)
compiled and passed 155 focused tests, including all 104 MCP unit tests, the
new numerical/projection owners, metadata/catalog contracts and legacy
explanation suites. Four new integration tests reached the same parity-harness
assertion because it included the executable's transport newline. The harness
now removes exactly that delimiter while comparing every semantic byte; the
corrected integration and later WhatChanged/alert changes await final-head
execution. The WhatChanged owner now also rereads protected non-event metadata
before its final authority observation.

The local compute environment disconnected during authoring. Hosted functional
feedback does not replace repository-owned DSR qualification; that lane still
reports existing dependency/policy/registry debt. Qualification gates and
release/physical-evidence claims remain unchanged.


## Calibrated explanations preserve missing evidence — 2026-11-14

Opt-in `fss explain --score-calibration` now requires an explicit score for every
contributing declared failure domain. It refuses missing, unused, positional and
duplicate-alias mappings instead of inventing bin-midpoint scores from support or
contradiction labels. One supplied calibration remains a shared failure domain;
event metadata does not manufacture distinct physical sensor identities. Coverage
stays an explicit gap without a current witness, and a below-threshold result no
longer says that no activity occurred.

The output identifies caller assumptions and binds their exact raw ppm values,
event revision and verified calibration into its receipt, including different
scores inside the same calibration bin. Ordinary explanations without this opt-in
retain their existing behavior. Added native CLI contracts cover success/refusal
immutability, shared calibration, absent and conflicting mappings, low scores,
calibration tampering, complete-output budgets and raw-score receipt identity.
These changes are independently source reviewed; their native execution is pending
after the compute workspace disconnected. No physical coverage, detector quality
or release qualification is claimed.

## Canonical scalar model-run discovery — 2026-11-14

`fss query --target reports` and MCP `query` now discover completed native scalar
model runs with `family=model_invocation_receipt`. Operators can recover exact
run/import/segment/interpretation selectors without having saved the original
terminal output. The typed `model_run` metadata also preserves the original
executor profile, recorded-model digest and decoded-frame root. Generic report
and record handles identify the actual receipt object; the semantic run identity
is never advertised as an available blob. CLI and MCP use the same complete,
bounded catalog and protected response contract.

Discovery verifies the native receipt/publication, exact frame completion and
original import/capsule metadata, including current deletion restrictions, under
one immutable owner. It reads no original media, decoded pixels, model bytes or
input/output tensors. Source availability remains unknown; tensor verification,
source reconstruction and model execution are explicitly not performed. Later
`fss-infer read` independently verifies current custody and privacy; replay also
requires the matching executor profile. Existing detector and zone families keep
their row semantics. All supported declarations are verified before filtering,
and pagination retains its complete-index and current-authority bindings.
See [report discovery](docs/AGENT_REPORT_CATALOG.md).

New contracts exercise exact selectors and real-object evidence handles, native
inspection of a discovered run, metadata-only CLI/MCP parity after payload loss,
invalid metadata outside the selected family, forged source linkage, deletion
before unlink, mixed receipt producers and cancellation. Scoped pinned formatting
and independent source review passed. Executed JSON Schema checks accepted five
positive cases and refused thirteen negative cases against each of the standalone
selector and actual MCP input schema: 36 validations passed. Native execution
remains pending under the local cache/resource limitations recorded below.
These source changes establish
no model-quality, physical-coverage or release-qualification claim.

## Immutable retained inference, detection and tracking reads — 2026-11-14

Native `fss-infer read`, `replay`, `detect` and `track` now use the sealed immutable
retained source and a read-only replay-authority constructor. They can inspect a
deployment while a writer is open without acquiring its publisher lock, creating
deployment directories, repairing journals or reconciling effects. Decoded-frame,
source, model, normalized-input and result verification share one nonrenewing
byte/read-attempt allowance through final revalidation. No result or export begins
until selected custody, publications, current privacy restrictions and authority
are revalidated. A damaged source or exhausted allowance refuses output.

Authentic historical executor profiles remain inspectable under exact original
receipt/run/manifest/delta bindings. `executor_profile` and `replay_compatible`
make that distinction visible; numeric replay requires the exact current profile
before execution. Historical completion anchors, native detection report bytes,
local track identities and ordinary computational partial-result semantics are
preserved. Read limits are explicit CLI options, with a cooperative 60-second
read deadline. This is a bounded observation, not an atomic snapshot or a hard
scalar-kernel deadline. See [inference](docs/INFERENCE_OPERATOR_WORKFLOW.md) and
[detection/tracking](docs/DETECTION_AND_TRACKING_WORKFLOW.md).

Seven new library regressions cover live writers, cumulative allowances,
corruption, tombstones/publication changes, stale authority, cancellation and
historical profiles. Six new subprocess regressions cover both native command
pairs, unchanged deployment bytes, damaged journals without recovery and
read-budget refusal without output/export; the shared parser also has a strict
allowance contract. Scoped pinned library and native CLI formatting, whitespace checks and
independent source review passed. Native compilation and test execution are
pending: the local host has severe resource pressure and an incomplete offline
dependency cache. The focused locked/offline library command exited 101 before
Rust compilation because `ctutils v0.4.3` is absent from the available exact
package caches. No dependency pins or qualification gates were changed. Existing
hosted checks were triggered by the direct-main
checkpoint and remain supplementary. The first bounded-video job stopped before
Rust compilation on existing dependency-admission, schema/domain registry and
documentation checks; it produced no compiler result for this change. No native
runtime pass, detector-quality
claim, camera result or release qualification is implied. Broad VIT-008 and
VIT-015 work remains open.

## Immutable QSR agent queries — 2026-11-13

Canonical `fss query --target qsr` and MCP `query` now expose the existing
retained, historically screened package-zone observations: complete sampled
counts/presence, sampled dwell and ordered lane-stage transitions/interruption
rows. The native reconstruction chain accepts the sealed immutable retained
owner, so these reads coexist with a writer and never invoke local recovery or
effect reconciliation. Original inference/source/capsule/adapter proof, current
mask/deletion restrictions and historical screening are verified under one
nonrenewing payload-byte/read-attempt allowance through final revalidation.
Native QSR bytes and report identities are preserved.

CLI requires `--verify-qsr-source=yes`; MCP requires the independent launcher
grant `--allow-qsr-source-verification` with a fixed root and principal. The
closed selector permits an exact report digest, bounded existing-zone roles,
ordered lane stages and an optional current anchor. Complete native values and
protected deployment context use the existing AOP-005 cognitive envelope, H0
handles and a 256 KiB complete-response ceiling. Unknown/masked samples and lane
interruptions remain explicit. Queue-wait, service, POS joins, physical identity,
continuous coverage and cross-camera journeys remain outside this evidence.
See [the operator workflow](docs/QSR_OBSERVATIONS.md).

Added six immutable-owner regressions, six canonical admission/complete-row
contracts, real Rust/CLI/MCP parity and unchanged-filesystem cases, and MCP
selector/authority tests. Scoped pinned formatting, whitespace checks, schema
metadata validation and 62 schema admission/denial cases passed. Hosted
[recording lifecycle checks at 656b043](https://github.com/Dicklesworthstone/franken_surveillance_system/actions/runs/43336593045)
compiled the changed reference/CLI code and executed native suites; they exposed
two recorder schema assumptions about all non-recording targets. The QSR branch
now explicitly excludes foreign selectors, while the regression retains the
legacy exclusions and checks QSR's intentionally shared payload-read budget.
Discovery tests now enumerate all five query targets and all nine existing
recording modes. Outbound discovery validation uses the bounded output-document
parser; the 64 KiB inbound request-frame limit is unchanged. The full MCP binary
suite accompanies the QSR process cases.
The QSR suites run in an early explicit reference-workflow step; their runtime
results remain pending at this checkpoint. Local compilation was interrupted
in dependencies and its workspace later became unavailable. No native DSR,
physical-camera result, measured detector accuracy or release qualification is
claimed by this change.

## Imported recorder queries and source-loss fusion — 2026-11-12

Canonical `fss query --target recordings --retained-import` and MCP `query` can
now reconstruct recorder UTC assertions from a completed destination import
without the original archive. Original receipt/request/codec/clock pins and a
separate source-verification grant remain required. The MCP launcher accepts
that grant with a fixed deployment alone; archive queries retain their archive
binding requirement. One immutable retained owner shares a nonrenewing payload
read balance across current history, native provenance, original packets and
final revalidation. It exposes no publisher or writer handle and refuses changed
custody, deletion, pending publications, partial journals or authority/effect
prefixes. Native unknowns remain visible; no clock, coverage or absence upgrade.
See [the retained recorder query](docs/AGENT_RETAINED_RECORDER_QUERY.md).

Fusion now supports bounded simultaneous sensor/failure-domain loss scenarios.
It preserves unavailable evidence and rebuilds remaining dependency clusters,
including splitting a cluster when a lost sensor was its bridge. The new
`fss-fuse --query --without-sensor/--without-domain` output preserves both complete
replay queries, decisions, raw calibration lineage and baseline transit context.
`EventFusionReport::explain_ablation` binds exact native candidate provenance and
the original historical authority basis without claiming current revalidation.
See [fusion ablation](docs/fusion_ablation.md).

The eight native fusion-core ablation tests **passed** on pinned
nightly-2026-08-31. New retained-source, canonical CLI/MCP and fusion integration
tests are authored and independently source reviewed, but remain **unexecuted**;
reference compilation attempts stalled without diagnostics and were stopped.
Pinned scoped formatting, whitespace and JSON-schema checks passed. The earlier
retention `HoldError` conversion compiler failure is repaired, but a native
reference build has not yet confirmed that repair. These checkpoints do not
qualify the runtime or a physical recorder. Full immutable QSR/inference remains
unfinished; VIT-008, VIT-012, VIT-015 and VIT-022 remain open.


## Exact interrupted deletion and retention recovery — 2026-11-12

Uncommitted canonical audit-looking bytes no longer disappear from the deletion
inventory merely because they name this site and a retained ledger anchor.
Import/sensor/event deletion, age and byte-target retention, review expiry and
policy adoption now independently rederive the exact requested plan before
exempting its unowned staged identity. Policy retries additionally rederive the
exact impact/record pair under the request, principal and generation. Forged or
unrelated proposals remain ordinary accounted content; a caller-supplied digest
is never an exclusion mask.

The same ownership-first scan preserves source-owned audit copies and verified
committed audit metadata. Shared scan/inventory state is restored between trials;
candidate cache and trial work have explicit hard bounds, and ordinary-scope
trials now check cancellation before further work and before returning a result.
Tombstone-before-unlink, approval binding and exact durable resume remain in place.

Adversarial regressions and existing interruption matrices cover forged/unrelated
proposals, cached-candidate bounds, source ownership, cancellation and read-only
re-preview across ordinary deletion, age/budget retention, review expiry and
policy staging. These new changes are **source reviewed, not natively executed**.
The local workspace disconnected; the restored environment lacked the pinned
toolchain. The original eight-file implementation was parsed by pinned rustfmt
before that loss, but subsequent final edits and tests have no formatting or
compile pass. Existing CI supplied genuine earlier native failure diagnostics;
the separate recorder regression repairs are recorded in
[the validation note](docs/validation/2026-11-12-recorder-regression-repairs.json).
Neither those earlier results nor this source checkpoint qualifies the new head.

This supersedes the unowned-staging limitation in the earlier privacy/effect
checkpoint below. Canonical immutable QSR and imported recorder source queries
remain separate work; no broad bead is closed.
See [retention cleanup](docs/retention_cleanup.md#audit-records-and-source-ownership).

## Discover native camera imports through canonical footage queries — 2026-11-12

`fss query --target footage` and the MCP `query` tool now include completed
native HTTP MJPEG, RTP/JPEG and AVC/HEVC window/catalog/page/gap/replay imports.
These already retained sources were previously skipped by the file-only reader.
The existing immutable owner verifies completion, exact publication and partition
membership, custody/capsule metadata, current deletions and final history without
opening a publisher, acquiring a writer lock or running recovery.

Every row carries its adapter, immutable generation and optional declared origin
identity. Native origin membership and deletion are checked; original packets,
HTTP wire, reconstructed media and origin-proof payloads are not hydrated. Their
availability and reconstruction remain explicitly unknown. Source-native times
are not converted to UTC and metadata matches cannot certify physical absence.
The expanded row/scope use v2 digest domains, so earlier file-only continuations
are refused instead of being silently reinterpreted.

Regressions cover offline AVC/HEVC replay discovery, unavailable original/proof
payloads, HTTP MJPEG, partitioned RTP/JPEG, metadata corruption despite excluding
filters, local origin tombstones, committed deletion, adapter-bound row identities
and real CLI/MCP response parity without writes. They are source-reviewed but
**not executed at this checkpoint**. The fresh local workspace lacked the locked
Asupersync cache; an isolated native model test attempt was SIGKILLed compiling
unchanged `fss-core`, before tests. A separate metadata-only core compilation
succeeded. The execution environment then became unavailable; reviewed edits were
preserved through GitHub. Final reconstructed files have not had a complete
rustfmt, compile or runtime pass. No qualification or camera interoperability is
claimed. See [the query contract](docs/AGENT_FOOTAGE_QUERY.md).
VIT-008 and VIT-015 remain open.

## Privacy closure, effect recovery and QSR read isolation — 2026-11-12

Three observed contract defects are addressed in separate direct-main commits.
The code and regression fixtures are source-reviewed and formatted; native
execution remains blocked before the changed reference crate.

- `fss-event qsr` now uses a reference-owned existing-store constructor that
  preserves prepared, committed and indeterminate effect states and obligations,
  including on refused reads. Exact original capacity limits remain required.
  The exclusive publisher lock and local recovery still apply; this is not the
  canonical immutable `fss/1` query boundary.
- All eight in-memory/durable alert observation and reconciliation entry points
  compare the complete supplied intent with the retained operation and verify its
  linked obligation before provider lookup. A genuine provider proof for another
  intent cannot terminalize an operation that merely reuses its ID.
- Deletion expands every direct and nested manifest holder before classifying
  audit candidates. Source-owned malformed prefixes and complete copied audit
  bytes remain ordinary closure members. Verified committed audit identities
  stay protected and shared copies are explicitly retained as
  `deletion_audit_metadata`. Unowned candidates require complete canonical
  decoding and local retained basis; completions must match a verified plan.

The deletion change preserves the existing convention for unowned canonical
local proposals. It does not prove which interrupted operation staged one;
exact caller-pinned staging context remains follow-up work across deletion,
retention, review expiry and policy adoption.

Seventeen new regressions cover exact journal bytes and durable reopening,
foreign intent/proof pairs, actual QSR CLI output, absent/corrupt/refused reads,
nested audit-shaped content, legitimate audit preservation and interrupted
staging retries. Pinned rustfmt, whitespace checks and retention-script syntax
checks pass. The genuine locked/offline native build, using one Cargo job,
single compiler workers and zero debug information, exited 101 when unchanged
Asupersync 0.5.0 rustc received SIGKILL. A separate metadata-only check of the
selected reference and CLI targets also exited 101 in unchanged Asupersync with
SIGKILL. Neither attempt reached the changed project code or executed its tests.

See the [QSR read boundary](docs/QSR_OBSERVATIONS.md),
[deletion audit-role rules](docs/retention_cleanup.md#audit-records-and-source-ownership)
and [typed continuation](docs/SESSION_HANDOFF_2026-11-12_PRIVACY_EFFECT_RECOVERY.json).
No release qualification or umbrella bead completion is claimed.

## Canonical transport stops and retained metadata read limits

Status: implemented and source-reviewed; the new Rust regressions remain unexecuted.

TCP ingress now checks canonical task cancellation and drain before every resumed
socket read. UniFi discovery checks the runtime and canonical owner before every
send/receive poll, preserves earlier candidates, and keeps prepaid byte reservations.
These guards do not install cancellation wakeups or replace the enclosing owner's
deadline and drain supervision.

Retained import manifests, sensor capsules inspected by retention, hold records,
and deletion plans/completions now pass their format limits into the spool read.
Retention also passes the remaining inventory metadata allowance before each
manifest/capsule read and charges the actual admitted manifest length. The 64 MiB
aggregate covers those inventory payloads; root/custody verification and history
reads retain their separate limits. Canonical formats and identities are unchanged.

Added contracts cover parked TCP cancellation/drain; four UDP cancellation/drain
cases with and without an earlier candidate; oversized manifest, capsule, hold,
and deletion metadata; and zero, exact, and exhausted cumulative metadata budgets.
The storage cases also check refusal without authority writes and successful retry
after restoring the original bytes.

Verification is limited to source/API review. The execution workspace disconnected,
and the initial supplementary [Rust workflow](https://github.com/Dicklesworthstone/franken_surveillance_system/actions/runs/43193433958)
stopped on unchanged registry/dependency policy checks before Rust tests. No native
test pass, formatting pass, release qualification, or umbrella bead closure is claimed.
Run the following with the pinned toolchain when execution is available, then the
applicable repository-owned qualification lanes:

```sh
cargo +nightly-2026-08-31 test --locked -p fss-runtime --test async_execution_contract tcp_ingress_
cargo +nightly-2026-08-31 test --locked -p fss-reference --test unifi_direct_discovery_contract parked_discovery_rechecks_canonical_cancellation_and_drain
cargo +nightly-2026-08-31 test --locked -p fss-reference --test retention_cohort_contract metadata_bounds
cargo +nightly-2026-08-31 test --locked -p fss-reference --lib deletion::retention::metadata_tests
```

## Source-verified recorder UTC through canonical CLI and MCP

The existing AOP-005 `fss query --target recordings` and MCP `query` now have a
closed selector for one exact AVC/HEVC replay receipt, independent source pins,
an explicit NTP era and an exact integer UTC interval. They preserve the native
query/report/index identities and project every matching, unknown and source-only
observation through the ordinary response/cognitive envelopes, together with
current deployment obligations and protected uncertainty.

Original packet reads require a separate operator grant: CLI
`--verify-replay-source=yes`, or MCP launcher
`--allow-replay-source-verification`. Clients cannot grant that permission or
override launcher roots/principal. The native context bridge accepts an opaque
permit derived from current query plus media-read capabilities, scoped to the
exact request and finite read bounds. Complete replay-reference deletion checks
precede original reads; matching deployment prefix/layout/deletion observations
bracket native verification. No publisher, recovery, network or media disclosure
path is opened.

The canonical surface defaults to 32 total rows, admits at most 128, and refuses
an over-budget or over-256-KiB response in full. Recorder assertions remain
unauthenticated clock evidence; calibrated exposure time, continuous coverage and
physical absence remain unknown. Existing catalog/node-clock UTC selectors keep
their distinct semantics.

Validation: the actual storage/custody/AVC/HEVC component suite passes **95 tests**,
including all nine prior read-only replay UTC regressions and an executable
pre-original receipt-admission regression. New deployment-context, parser, MCP and real-process
contracts are authored; full execution remains pending. Native and single-thread
metadata-only full-graph builds were both killed in unchanged Asupersync 0.5.0
before the new deployment bridge and CLI compiled. This is component evidence,
not full runtime qualification. See the
[operator guide and exact boundaries](docs/AGENT_RECORDER_TIMESTAMP_QUERY.md).
VIT-008, VIT-015 and VIT-022 are advanced but remain open.

## Recorder UTC queries from imported custody

`fss-file query-replay-utc` queries a completed whole-receipt AVC/HEVC import after
the source archive is offline. Independent receipt/request/scope pins and an
explicit NTP era drive the existing native packet-time projector. The result
retains the archive query's canonical identities and inner JSON projection inside
a wrapper naming the current import. Missing/malformed assertions, HEVC
source-only observations and partial retrieval remain explicit; capture-time and
coverage claims are unchanged.

Whole-query limits precede original payload reads. Codec-owned reconstruction,
final companion readbacks and current completion/deletion checks avoid temporary
archives or fabricated source slots. The command performs no network acquisition,
pixel decoding or evidence publication.

Six reference contracts, two parser cases and three actual-process cases cover
parity, offline operation, independent pins, limits, cancellation, corruption and
committed deletion. At this implementation checkpoint, source/API review, scoped
formatting and whitespace checks are complete; the added native cases remain
unexecuted. No native pass or hardware qualification is claimed. See the
[operator guide and exact bounds](docs/RETAINED_RECORDER_TIMESTAMP_QUERY.md).

## Whole recorder replay custody through ordinary retained analysis

`fss-import-rtsp replay` now imports a complete, independently pinned AVC/HEVC
replay receipt together with every native original window into the ordinary
retained-media workflow. The original capture approval, requested/acknowledged
protocol ranges, optional protected ONVIF recording-selection provenance and
termination/publication state survive import. Empty or over-budget receipts refuse
as a whole. Positive decode gaps require explicit approval and remain visible;
source-only HEVC tails remain evidence, never fabricated samples.

Cold destination verification reconstructs all original packet windows and the
exact derived MP4 without reopening the source archive. Retained range reads,
native decode, movie selection, original export and deletion use the full replay
closure. `fss-file inspect` and `verify` expose verified retained replay metadata;
`verify` additionally performs full original-source reconstruction. Existing
window/catalog imports retain their identities. Requested recorder UTC never
becomes calibrated sample time: capture time remains unknown or an independently
approved operator assumption, and historical retrieval completeness stays unknown.

Validation: **36 adapter registry tests passed**, including the unchanged previous
freeze digests and the new current generation. Pinned scoped Rust formatting,
whitespace checks, shell syntax, Draft 2020-12 schema validation, exact JSON field
agreement and independent source/API reviews passed. The **22 new native cases**
(13 reference contracts, five command-plan cases and four real CLI process cases)
remain **unexecuted**. Local compilation was repeatedly SIGKILLed in unchanged
Asupersync 0.5.0 or `fss-core` before the changed feature source compiled, including
single-job builds with debug metadata/incremental disabled and a final bounded
glibc-arena attempt. There is no passing native compilation or runtime result yet.
Existing hosted supplemental checks are triggered by direct commits; their result
does not replace repository-owned release qualification.

See [operator commands, provenance and precise limits](docs/RTSP_REPLAY_IMPORT.md).
This closes the implemented replay-provenance handoff gap within VIT-022 while
leaving hardware recorder interoperability, remote search, calibrated device time
and proof of complete historical retrieval open. VIT-022 is not closed.

## Cold recorder-reported UTC queries over retained AVC/HEVC

`fss-archive query-replay-utc` now connects the native ONVIF 0xABAC timestamp
parser to independently pinned replay receipts and cold original-source
verification. Exact native packet mappings produce sample citations, explicit
unknowns and separate HEVC source-only lookahead. Whole access-unit ownership
includes AVC parameter sets relocated into initialization and HEVC in-band
prefixes. Missing first assertions cannot be repaired by later packets;
conflicting or malformed assertions remain unknown.

An explicit external NTP era yields outward-rounded nanosecond enclosures of
recorder assertions. Decode/presentation order, B-frame reordering, raw NTP and
C/E/D/T flags remain visible. Requested/acknowledged ranges, receive clocks and
RTCP never substitute for historical UTC. Low-byte CSeq agreement does not prove
full PLAY identity. Physical clock error, coverage and absence remain unknown.
Deterministic index/report identities bind every association and exact query,
while existing source, live capture and replay receipt encodings remain unchanged.

Metadata admission precedes original I/O. Every original child read is capped by
the remaining native 32 MiB window allowance before allocation, including hostile
later-child replacements. Sample/packet limits bound admitted and projected
counts; malformed descriptors can still consume the verifier's intrinsic bounded
per-window work before refusal. Result ceilings count matches, unknowns and
source-only rows together; no partial report is returned on budget, custody or
cancellation failure. Final source/receipt/tombstone checks remain mandatory.

Validation: **36 native parser contracts passed** on pinned nightly `2026-08-31`:
18 replay-extension/era contracts and 18 shared production ONVIF wire contracts,
with zero executed-test failures or ignored cases. The latter target exercises
14 recorder-wire and four existing snapshot-wire contracts. The 18 new native
source/custody and eight new CLI process contracts remain **unexecuted**. Four
full-build or metadata-check attempts were terminated by SIGKILL while compiling
unchanged Asupersync 0.5.0, before the new reference or CLI feature source compiled.

Independent source/API review, scoped pinned formatting and `git diff --check`
are complete. The parser passes do not establish cold-query source association,
custody or operator execution, hardware interoperability or release qualification.
No dependency or qualification gate has changed. The [retained native results](docs/validation/2026-11-10-recorder-time-native-results.json)
record exact source identities, commands, passing targets and blocked attempts.

See [operator commands and precise time/budget semantics](docs/RECORDER_TIMESTAMP_QUERY.md).
The separate [whole-receipt retained import](docs/RTSP_REPLAY_IMPORT.md) now preserves
replay provenance through ordinary analysis, with its own validation scope above.
Calibrated device time and complete historical retrieval remain open. This advances
VIT-022 without closing it.

## Full-class detector probabilities before foreground selection

Recipe `fss.onnx_rgb_package_recipe.v6` now provisions split-output detectors
whose scores are mutually exclusive class logits. Native Softmax includes the
complete original class axis before selecting explicit label slots, so omitted
background/no-object classes retain their probability mass. Selected foreground
scores are never renormalized. The package requires probability interpretation
and rejects a second activation, objectness or conflicting conversion modes.
Existing v1-v5 recipe meanings and the FMPK/report formats remain unchanged.

The adapter supports explicit Rows/Channels layouts, 1-257 original classes and
up to 256 selected classes. It preserves raw boxes/logits, auxiliary outputs,
source bytes, parameter bits, IR version and generation. Temporary normalization
stays internal. Complete expansion bounds, original conversion work, source-name
reservations and cancellation remain enforced. Privacy replacement still occurs
before image/model execution and private-footprint screening after detection.

All **82 unfiltered native attention/import tests passed** on the pinned nightly,
including eight new Softmax and eight pyramid contracts. Both production executors
and actual canonical/Safetensors reload are exercised with independent oracles,
all layout combinations, an omitted dominant background, 257-class normalization,
resource boundaries and cancellation. The seven newly added v6 package/CLI
contracts cover archive reload, one correct foreground detection, masked-pixel
invariance, strict admission, v4 compatibility and exclusive output creation;
their full-runtime execution remains pending.

Scoped pinned formatting passes on all 13 touched Rust files. Standard Draft
2020-12 schema validation accepts the complete v6 fixture, rejects 12 malformed
variants and retains v4 fixture validity. Robot documentation was regenerated
from the merged registries, including concurrent recording changes. The prior
native runtime builds stopped at unchanged Asupersync with SIGKILL, and hosted
jobs still lacked assigned runners at the last observation. No full runtime,
local DSR, hardware interoperability or trained-model accuracy pass is claimed.

See `docs/ONNX_PACKAGE_IMPORT.md`, `scripts/check_onnx_package.sh` and
`docs/SESSION_HANDOFF_2026-11-10_MODEL_PROVISIONING.json`. WP-080/FSS-138/FSS-139
remain open beyond these admitted detector conversion profiles.

## Historical recording discovery through protected native capture

Operators can now run `fss-onvif recordings` to obtain a complete bounded private
recording inventory, `fss-onvif replay` to select one exact recording/codec/interval
and obtain its scoped URI, then `fss-capture-rtsp from-onvif-replay` to acquire original
AVC or HEVC media through the existing native archive owner. This closes the manual
recorder-URI gap while preserving separate discovery and capture approvals.

Selection validates exact recording token, one video track, state and every supplied
recording/video bound before acquiring a URI. Unknown extrema and URI lifetime remain
explicit; there is no interval clipping, live fallback, continuous-retention or
calibrated historical-time claim. The existing HTTP, Digest/UsernameToken, scoped RTSP,
finite work/deadline and cancellation owners remain in use.

The protected handoff retains complete canonical information, services and response
identities. Native request construction binds nine observation/file pins before deriving
the recording namespace. Exact outer capture approval survives in the durable companion
receipt. Input replacement, relaxed permissions, unapproved overrides and nested-only
approval refuse. Independently pinned cold inspection verifies source provenance and
every original window after the private handoff is removed. Direct AVC/HEVC canonical
bytes and original recording formats remain unchanged.

The two feature checkpoints add 40 distinct contracts: 14 shared production-wire,
10 native HTTP, 4 operator-plan/signing, 5 actual producer-process, 3 source-receipt and
4 protected capture-process cases. Core tests exercise the same 14 production-wire
contracts. The focused repository-owned script includes the new targets and existing
ONVIF/direct-replay regressions; no gate, dependency, runtime or toolchain pin changed.

Final GitHub snapshots have independent source/API/authority review. They have not been
compiled, formatted or executed after the executor became unavailable. Earlier local
production modules parsed with the pinned formatter, but that is not verification of
the final reconstructed snapshot. The exact preceding 163-pass/10-failure native run
and its separately committed corrections remain recorded without claiming a later pass.
Native execution, local DSR, hardware interoperability, remote search sessions, multi-video
selection and historical per-frame UTC indexing remain open. VIT-022 is not closed.

See [operator commands and semantics](docs/ONVIF_RECORDING_DISCOVERY.md) and the
[continuation record](docs/SESSION_HANDOFF_2026-11-10_RECORDING_DISCOVERY.json).

## Multi-scale ONNX detector provisioning

Recipe `fss.onnx_rgb_package_recipe.v5` now provisions native detector packages
from separately named NCHW/NHWC feature-pyramid outputs. Each level explicitly
binds its output, unique stride and layout. The importer validates exact
target/stride shapes, packs levels in caller order, and runs the existing DFL
decoder into a distinct rows/pixel-corners head. Temporary packing stays private;
original outputs, source bytes and parameter bits remain retained.

The package and CLI preserve explicit labels, probability/logit interpretation,
objectness, privacy preprocessing and existing NMS behavior. Packed DFL, pyramid
DFL and split-head assembly are mutually exclusive. All generated work shares
the original import and decoding bounds. Recipe v1-v4, FMPK and report formats
retain their meanings; no model family, trained accuracy or activation is inferred.

All 74 unfiltered native attention/import contracts passed on the pinned nightly,
including eight new pyramid cases, both production executors, actual
canonical/Safetensors reload, independent RGB/grid oracles, bit-exact score tails,
all mixed layouts, cumulative limits and cancellation. Three additional package
contracts and three CLI contracts cover source-preserving archive reload,
privacy screening, strict recipe admission and exclusive output creation; their
full-runtime execution remains pending on the hosted native runner. The strict
v5 schema and complete fixture validate, scoped formatting passes, and generated
robot documentation now matches the machine registries.

See `docs/ONNX_PACKAGE_IMPORT.md` and `scripts/check_onnx_package.sh`.
This advances the bounded detector provisioning/execution path in WP-080/FSS-139;
it does not establish arbitrary pretrained-model compatibility or release qualification.

## HEVC recorder replay session admission

The shared native RTSP session now admits explicit replay SETUP for both AVC and
HEVC. Previously the HEVC archive/CLI owners selected replay correctly, but the
session's H.264-only gate refused the next request with
`Authentication(Session(State))`, before any SETUP reached the recorder.
Live/replay mode separation, replay acknowledgement containment, Digest retries,
response deadlines and JPEG/metadata exclusions retain their existing contracts.

Six protocol regressions cover exact HEVC wire requests, negotiated SSRC,
contained and malformed acknowledgements, recorder status refusals, Digest
correlation/deadlines, and excluded codecs. The archive refusal fixture now
checks the earlier source-bearing Description fault for an absent payload,
including original SDP, closed transport, empty archive and unchanged pin journal,
for both live and replay. Configuration refusals still require Selection errors.

This repairs the production cause exposed by native hosted run 42758095012
(job 129637080496). Source review is complete; execution of the new regressions
and affected archive/CLI suites remains pending while the local executor is
unavailable. No runtime, dependency, profile bound or qualification gate changed.

## Durable local review delivery and restart reconciliation

`fss-export review-read` now records a guarded destination-bound attempt before
creating a private file, then records completion only after complete held-file
readback and renewed grant/source/privacy/deletion checks. Stable delivery
identity permits a fresh current-time attestation after a restart. A synced
complete file can be reconciled without rewriting; a missing or partial file
remains explicitly indeterminate and is never automatically recreated.

Completed retries recheck exact bytes, length, device/inode, private mode,
single-link status and retained modification/change timestamps. They return the
same receipt without another ledger transition. Generic append APIs cannot
forge either delivery family or shadow its object namespace. Original reader
scope remains bound across retries; adding the separately required export-commit
capability to a read-only preview does not change that binding.

`review-delivery-show` exposes recipient-scoped audit metadata after expiry,
revocation and deletion without reading the external file or granting disclosure.
Delivery audit children contain metadata only, so source deletion and the
concurrent explicit review-expiry cleanup can remove pixels without destroying
the delivery history. A local readback receipt does not assert remote receipt,
authentication, permanent file presence or copy recall.

All five canonical record contracts passed on the pinned nightly against the
exact production wire module. Six native lifecycle contracts, four CLI
restart/filesystem contracts and one CLI admission contract cover the new
behavior; their full-runtime execution remains unverified. The 19 scoped review
modules pass the semantic import check, and each of the three new canonical
domains is registered once. Pinned formatting and scoped whitespace checks pass.

The initial reference check and a fresh native-test build on merged source
`48d2bc7` both stopped when unchanged Asupersync 0.5.0 rustc received SIGKILL,
before FSS delivery diagnostics or test execution. The signal alone does not
establish the exact kill cause. The hosted jobs were still queued or pending
without an assigned runner at the final observation. No runtime, dependency,
toolchain or qualification gate was replaced or weakened; no native integration
or release-qualification pass is claimed.

This advances VIT-023 / FSS-068. The exact commands, passing checks, retained
native build log and outstanding validation obligation are recorded in
[`SESSION_HANDOFF_2026-11-10_DELIVERY_LAYOUT.json`](docs/SESSION_HANDOFF_2026-11-10_DELIVERY_LAYOUT.json).
See [`RETAINED_REVIEW_MEDIA.md`](docs/RETAINED_REVIEW_MEDIA.md) for operation and recovery.

## Native ONNX pixel shuffle and unshuffle

The opset-13 importer accepts static positive rank-four F32
`DepthToSpace` (default DCR or explicit CRD) and `SpaceToDepth`.
Both lower to the existing native Reshape, Transpose and Reshape operators.
No runtime operator, generated parameter tensor, foreign framework or frozen
Model IR v1 identity is added. Complete helper-expansion quotas, checked shape
arithmetic, source-name reservations and cancellation apply before expansion.

All **50** targeted attention/import regression contracts passed on
`nightly-2026-08-31`, including **nine new spatial contracts**. Positive fixtures
execute the real scalar and optimized implementations before and after canonical
graph/Safetensors reload. Literal and independent coordinate oracles cover
DCR/CRD ordering, inverse composition, convolution heads, multiple batches,
rectangular shapes, blocks 1–3 and extreme finite sample bits. The established
isolated-import command excludes 16 unrelated embedded executor unit tests.
This is focused FSS-138/FSS-139 progress; broader model qualification remains open.
See [`onnx_import.md`](docs/onnx_import.md).

## Source-preserving cleanup of expired review derivatives

`fss-event delete review-expiry-plan` now inventories current retained reviews
for one exact sensor and classifies immutable grant expiry against explicit
owner-attested time bounds. `review-expiry-commit` revalidates the complete
selection and deletion closure against its exact plan and approval. The new
v4 scope selects derivative roots with an empty source-import member list;
source recordings, current sibling reviews, shared media and bounded issuance
audit metadata remain retained. Active source holds exclude their descendants;
unheld eligible reviews can still be selected. The closure follows downstream
review references without following provenance back to original evidence.

The existing tombstone-before-unlink protocol denies media reads through every
interruption. Cold retries resume the same retained plan, and completed retries
return the same completion without another mutation. `fss-export review-show`
reports deleted audit metadata, exact plan/completion and historical revocation
separately. Agent orientation names the deleted reviews and retained sources.
Original deletion v1/v2/v3 and live review-report formats remain unchanged.

Twelve reference lifecycle contracts, two canonical-selection unit contracts,
five actual-process CLI contracts and three parser contracts cover expiry
uncertainty/boundaries, held and unheld cohorts, current sibling/shared-byte
preservation, orphan-source preservation, every deletion cutpoint, cold retries,
stale time/holds/approvals, metadata inspection, source deletion and strict
inventory limits. Pinned Rust parsing/formatting of changed clean files and
whitespace checks pass; native execution is pending the supplemental focused
hosted run. The unchanged local Asupersync compiler-memory blocker remains;
no local full-build or release-qualification pass is claimed.

A follow-up correction permits a newly approved grant to reconstruct identical
screened payloads from a preserved original after completed derivative expiry.
Every historical deletion of either reusable payload must be that narrow scope;
the new preparation must include each verified completion anchor. Incomplete or
source-scoped deletions still refuse, old grants remain denied, and an exact old
completion retry cannot unlink the new publication. Regressions continue through
a second expiry, a new hold and eventual source deletion. The reference hold
fixture also now uses a valid identifier under the existing admission rules.

This advances VIT-006 (`fss-vit-je36t.6`) and VIT-023
(`fss-vit023-review-export-w8aai`). It provides exact local physical cleanup;
automatic scheduling, authenticated remote review, upstream copies and broader
production qualification remain open. See
[`REVIEW_MEDIA_EXPIRY.md`](docs/REVIEW_MEDIA_EXPIRY.md).

## Native HEVC recorder-window retrieval

The bounded recorder replay path now supports HEVC as well as AVC. An explicitly
approved HEVC request selects replay SETUP/PLAY before the first protocol request,
requires the pinned SSRC and validated closed UTC acknowledgement, and retains
original windows through the existing native HEVC source and publication owners.
Protocol refusal cannot fall back to a live stream. The HEVC request, decode clock,
receipt and slot have independent canonical domains; all existing AVC durable
encodings remain unchanged. `fss-archive inspect-replay --codec hevc` requires
the exact receipt root, request and scope and revalidates every original through
the native HEVC loader. Wrong codec, changed pins, damaged custody and deleted
originals refuse.

New contracts exercise native automatic selection, real loopback CLI acquisition
and acknowledgement refusal, codec separation, interrupted receipt publication,
cold reopen and archive inspection. Parsing with pinned rustfmt and whitespace checks
pass. Full local reference/CLI execution remains blocked by the unchanged
Asupersync 0.5.0 metadata compiler being killed before FSS diagnostics (about
1.98 GiB peak RSS in the recorded baseline). The new repository-owned
`scripts/check_recording_lifecycle.sh replay` runs these supplemental contracts
early in the hosted workflow; results are pending at this implementation
checkpoint. No dependency, toolchain pin or qualification gate was weakened.

This advances `fss-vit022-recorder-retrieval-5js5o` / VIT-022. Profile G discovery,
vendor inventory, verified upstream retention and full qualification remain open.
Requested and acknowledged UTC are recorder assertions, not frame capture times
or proof that the whole requested interval was retrieved. See
[`RTSP_RECORDER_REPLAY.md`](docs/RTSP_RECORDER_REPLAY.md).

## Retained screened review clips and local delivery

`fss-export review` adds the local acquisition-to-review step: an exact retained
movie interval is decoded through the native AVC/HEVC owners, screened using
the current mask binding, and retained as timed grayscale Matroska with a
separate canonical recipient grant. Presentation order, partial trims, repeated
edits and explicit holes retain their existing meaning. Source originals remain
provenance dependencies and are not included in the derivative delivery graph.
The grant binds the exact source/root, sensor, movie interval, privacy digest and
generation, recipient, purpose, issuance/expiry and maximum bytes. Rendering,
source verification, cached luma and output have independent bounded allowances.

Publication requires exact approval and guarded authority transitions after
root-last custody. A staged root without the issuance transition cannot be read.
Recovery verifies the original root-publication basis and repeats the native
renderer before admitting a candidate left by an interrupted publication; even
a checksummed graph containing fabricated media, source claims or a genuine but
wrong historical anchor refuses. Generic ledger appends cannot forge either
review family or reuse the reserved object namespace under another family.

`review-show`, `review-read` and `review-revoke` provide metadata inspection,
separately approved private local delivery, and idempotent withdrawal. Delivery
checks the exact local recipient, explicitly attested current-time interval,
current byte allowance, source/privacy state, revocation and committed deletion
before releasing media. Both source and derivative root records are checked on
disk, so a cached publication cannot hide missing or corrupt source custody.
Metadata inspection remains available after source-root damage; it does not
authorize delivery. The file approval also binds the canonical destination
and parent-directory identity; Linux delivery creates a new private `0600` file
through the held protected directory. Source deletion covers the derivative
closure and denies access at plan commitment, before unlink finishes.

This is a local trusted-caller profile. It does not authenticate external
reviewers, integrate FLDT, attest payment-zone masks, certify capture time,
retain an external delivery receipt, recall delivered copies, or schedule
physical erasure at expiry. Raw grayscale output is limited to short intervals
and 64 MiB. See [the operator contract](docs/RETAINED_REVIEW_MEDIA.md).
VIT-023 and FSS-068 advance; their broad beads remain open.

**Validation on 2026-11-10:** all **32 new review contracts passed** in the
isolated pinned-nightly supplementary step on source commit `e42713f8`: seven
canonical grant cases, seven retained native renderer cases, eleven durable
lifecycle integration cases, and seven review CLI cases. The
[verified focused job](https://github.com/Dicklesworthstone/franken_surveillance_system/actions/runs/42751437197/job/129618113635)
completed that step successfully at 03:56:44 UTC. This verifies exact screened
pixels, B-picture timing, partial trims, repeated edits and holes, cumulative
limits, cancellation, cold reads and retries, forgery refusal, recipient/time
restrictions, revocation, source deletion, private file delivery, and current
durable source/derivative root checks. The positive HEVC fixture uses its valid
initial IDR range; the missing-RASL refusal contract remains intact.

The [runtime contract evidence](docs/validation/2026-11-10-review-runtime-contracts.log)
retains the current-source GitHub API success witness and earlier verbatim
per-test output. At capture, the complete job was still active, so its final
per-test log was not yet available. The preceding checkpoint passed all seven
new CLI cases and nine of ten lifecycle cases; its sole review failure was the
HEVC positive-fixture interval corrected before this successful focused run.

All 25 existing movie component contracts also passed against the actual
production sources: ten output-cache, eight timing and seven native RTSP timeline
cases. The [native component log](docs/validation/2026-11-10-retained-review-movie-components-direct.log)
records exact direct compiler commands. Seven grant cases also passed in the
separate [direct grant lane](docs/validation/2026-11-10-review-grant-tests.log);
these overlap the full-runtime grant cases and are not additional distinct
tests. Existing original export (23), offline custody integration (14), deployment
(15), and deployment recovery (36) contracts passed on earlier checkpoints. The
[retained build evidence](docs/validation/2026-11-10-review-reference-build.md)
separates those regressions from the new review results.

Complete repository qualification remains open. The preceding full supplementary
job failed an existing ONVIF operation-recovery journal assertion and exhausted
its thirty-minute limit during a later multipart dwell CLI contract. The latest
whole job was still running when the focused result was recorded. Final local
Cargo checks were killed in unchanged Asupersync 0.5.0 before reaching FSS
diagnostics; [the local build record](docs/validation/2026-11-10-review-local-build.md)
documents this boundary. No local full-build pass or release qualification is
claimed. No production dependency, pinned toolchain, runtime, quota or
qualification gate was weakened.

## Pinned native acquisition, UTC selection and static detector controls

`fss-import-rtsp query` now reads only the exact selected native recording
closures through one cumulative read-only capability. It no longer opens the
archive publisher, acquires its writer lock, recovers the archive or reads
unrelated source payloads. Both AVC and HEVC still undergo complete native
packet replay and remux verification. Selected objects, root bindings and
deletion markers are checked again before each recording is released, with
current authority checked throughout the final pass. Completed windows are not
reread for later windows. The v2 operator approval binds the new source policy
and all read allowances; existing native import and v1 core-plan identities
remain unchanged. See [the reader contract](docs/PINNED_RECORDING_READS.md).

`fss-import-rtsp query-utc` connects protected UTC session and namespace-discovery
queries to approved acquisition. It preserves each selected window's exact
source generation, codec, clock correlation and catalog memberships, including
every unknown-time candidate. It retains complete native windows under the
existing source-closed identities and shares frame, original/media-byte, read,
I/O-call and native-work limits across the selection. Preview refuses oversized
complete provenance before mutation. A partial failure preserves completed
receipts and reports any uncertain current publication; a fresh approved plan
reconciles completed imports. Conditional node-clock metadata does not become
camera exposure time, packet-to-clock correspondence, continuity or absence.
See [UTC acquisition](docs/RTSP_UTC_QUERY_IMPORT.md).

The ONNX static shape evaluator now admits bounded INT64 `Slice`, explicit
INT64 `ConstantOfShape`, exact integer `Equal` and broadcast `Where`. This
extends detector-export shape/control compatibility while keeping the existing
eight-element/rank-one limits, runtime operators, cumulative quotas and native
executor contracts. Compile-time Bool values cannot escape into runtime tensors.
See [ONNX import](docs/onnx_import.md).

**Validation on 2026-11-09:** the pinned nightly passed 58 model contracts
(including ten new shape-selection cases) through actual scalar/optimized
execution and canonical graph/Safetensors reload, with 18 unrelated embedded
executor unit tests filtered. It also passed all 50 recording component tests
(17 new cases) over the actual production object, spool, publisher, custody and
AVC/HEVC replay modules. Evidence includes held-writer-lock retrieval, unrelated
corruption isolation, checksummed source/index forgery refusal, cumulative
quotas and authority revocation during final rehash. Logs are retained for
[model selection](docs/validation/2026-11-09-shape-selection-native-tests.log) and
[native recording reads](docs/validation/2026-11-09-pinned-recording-native-tests.log).
The new reference acquisition and CLI contracts are authored and independently
source-reviewed but remain untypechecked/unexecuted here: the previously
observed Asupersync metadata compiler SIGKILL remains the full-runtime boundary.
The native component harness does not qualify `ReferenceDeployment`, the
retained-import adapter, CLI or release. No production dependency, runtime,
quota or qualification gate was substituted or weakened. See the
[current typed handoff](docs/SESSION_HANDOFF_2026-11-09_PINNED_UTC.json).
FSS-139, VIT-008 and FSS-068 advance; broad beads remain open. Retained screened
review derivatives with separate grants, expiry/revocation and delivery remain
the next acquisition-to-review gap.

## Explicit split detector heads and query-selected recording acquisition

`fss-infer import-onnx` now accepts strict recipe v4 for detector exports with
separate named boxes and class-score outputs. Both layouts, the ordered source
class slots, box interpretation and probability/logit semantics are explicit.
The native assembler preserves original source bytes, outputs, parameters and IR
version, using only existing Transpose/Slice/Concat operations. Contiguous class
runs share slices; a complete score axis needs only the final concatenation when
both outputs already use rows layout. Objectness and simultaneous DFL assembly
refuse. Existing v1-v3 recipe behavior and package/report wire formats remain.
See [the complete v4 package contract](docs/ONNX_PACKAGE_IMPORT.md).

`fss-import-rtsp query` now turns one protected, pinned decode-clock catalog query
into a read-only metadata preview and an exact approved acquisition. It imports
only selected whole windows under their existing native source-closed identities,
checks the complete catalog descriptor before publication, and shares cumulative
frame, original/media-byte and native-work allowances. It retains every indexed
gap without copying an incomplete catalog root. Current authority is rechecked,
and existing-only destination opening preserves unrelated pending effects.
A failure reports completed imports and any uncertain current publication.
A changed deployment prefix requires fresh approval; unchanged child identities
reuse completed imports. Capture time stays unknown, and later review still
requires current privacy screening. See [query-selected acquisition](docs/RTSP_QUERY_IMPORT.md).

This earlier checkpoint used archive publisher recovery and one exact catalog
in native decode ticks. The pinned-reader and UTC acquisition extension above
supersedes those source-read and selection limitations. Selected-original byte
quotes still differ from total two-pass source I/O. Remote reviewer grants,
payment-zone attestation, retained derivative custody/expiry/revocation and
delivery remain open.

**Validation on 2026-11-09:** after the runner recovered, the pinned nightly passed
all 31 focused model contracts, including ten new split-head cases and the actual
pixel-dependent package fixture through both production executors and canonical
graph/Safetensors reload. Sixteen unrelated embedded executor unit tests were
filtered; both backends execute within the feature contracts. Scoped rustfmt,
whitespace and v4 JSON schema/fixture validation pass. The full package/parser/CLI
and twelve new recording reference contracts plus five recording CLI cases are
source-reviewed but not typechecked/executed here: the previously observed
Asupersync 0.5.0 metadata compiler SIGKILL remains the full-reference boundary.
No runtime, dependency, feature or qualification gate was weakened. See the
[retained native log](docs/validation/2026-11-09-split-head-native-tests.log) and
[current typed handoff](docs/SESSION_HANDOFF_2026-11-09_SPLIT_QUERY.json).
This advances FSS-139, VIT-008 and FSS-068; broad beads remain open.

## Interrupted recording review and normalized feature heads

`fss-import-rtsp --decode-gaps preserve` now selects a distinct approved native
catalog/page import profile for interrupted recordings. It keeps original decode
and presentation coordinates, retains and replays every original, and binds each
gap into both the retained segment and source capsule. Overlaps, changed decoder
initialization and reordered pages still refuse. The default continuous profile's
canonical bytes, identities and approvals remain unchanged.

`fss-file select-movie` and `export-movie --output-timing movie` accept the new
retained profile. They reopen the complete original closure, quote separate native
decoder runs and keep presentation holes in the requested output envelope. No
frame is stretched across a gap. Current destination privacy masks apply before
selected pixels are cached. A query inside missing footage reports no pictures;
it cannot establish event absence or camera coverage. See
[native catalog review](docs/RTSP_CATALOG_IMPORT.md#preserve-a-known-gap-explicitly).
This advances VIT-008, FSS-068 and the local-review portion of VIT-023; remote
reviewer grants, derivative custody and delivery remain open.

The ONNX importer now supports opset-13 `ReduceSum` and `ReduceL2` through existing
native operations, enabling weighted pooling and normalized feature heads.
Static axes, keepdims and Sum's empty-axis no-op follow their precise opset forms.
All helper nodes and parameters are admitted under the existing quotas; L2 uses
the existing Model IR v2 Sqrt. No dependency or frozen operator contract changed.
See [summed and normalized feature heads](docs/onnx_import.md#summed-and-normalized-feature-heads).
This advances FSS-139 without qualifying a trained model.

**Validation on 2026-11-09:** the exact pinned nightly and locked offline closure
passed all 21 attention/reduction feature contracts (eight new), executing both
production executors and canonical graph/Safetensors reload. Sixteen unrelated
embedded executor unit tests were explicitly filtered in that target. All seven
native RTP/movie component contracts also passed, including gap-preserving AVC
and HEVC output. Full reference/CLI validation remains blocked before project
typechecking: both the standard pinned build and one serial-compiler, reduced-MIR
retry received SIGKILL while compiling unchanged Asupersync 0.5.0 metadata.
The new retained integration and CLI contracts are authored and independently
source-reviewed, but untypechecked and unexecuted here. No runtime dependency,
feature, lockfile or qualification gate was weakened. Exact commands, successful
test scope and failure evidence are retained in the
[session handoff](docs/SESSION_HANDOFF_2026-11-09_GAPS_REDUCTIONS.json).

## UTC review across capture sessions and source generations

`fss query --target recordings --sessions '<JSON array>'` and MCP `sessions` now
combine one UTC interval across one through eight independently pinned capture
sessions of the same exact sensor and stream. Inputs may use different native
AVC/HEVC codecs, source generations, historical anchors, receive/decode clocks
and clock-correlation policies. Each source retains its complete catalog and
clock provenance, its own conditional gaps and its share of the output quote.
Session and catalog input order does not change canonical identity.

The existing catalog and UTC selectors now share one reader across the complete
union, with one final revalidation. Defaults admit 512 indexed descriptors,
64 catalogs and eight clocks within 64 MiB of total archive metadata reads;
individual sessions retain the eight-catalog/64-descriptor ceiling. Output and
whole-window hydration quotes are aggregate, never replenished between sources.
Every unavailable-clock window remains required under every interval. Repeated
scopes/publication pins and aliased window roots or slots across distinct
sessions refuse, including aliases outside the selected output.

Protected context checks current authority/effect history, layout and deletion
state around the native read under one cumulative deployment allowance. Current
deletion restrictions cover the complete reference union, including sources that
return no rows. CLI/MCP output retains its 32-window and 256 KiB ceilings. The
literal closed JSON selector preserves exact 64-bit decimal strings and cannot
mix with legacy source/catalog/clock options or override MCP launch bindings.

This advances VIT-008 and the recording portion of VIT-015. It preserves
independent conditional node-clock observations; it does not establish clock
equivalence, camera exposure time, physical continuity or absence. Unpinned
sessions/catalogs are outside the query. See the
[complete session-query contract](docs/RECORDING_SESSION_UTC_QUERY.md).

**Validation:** 31 new contracts are authored and independently source-reviewed:
14 native union cases, seven protected-context cases, two parser cases, three
MCP/schema cases and five CLI/MCP process integrations. They include the full
512-descriptor default input, eight-session/64-catalog/32-row protected projection,
zero remaining output/quote with a verified empty later source, late mutation,
and committed deletion of an unselected source. Pinned scoped formatting and
whitespace checks passed. The Python schema suite ran 64 cases: 63 passed and
one existing case was skipped. An exhaustive structural check of 524,288
selector-presence combinations admitted exactly seven complete recording modes
with no overlaps; it is not a native execution result. No Cargo retry was made:
the unchanged Asupersync compiler SIGKILL documented below still prevents a
verified native build or executed integration result on this host.

## Durable per-sensor retention policies and exact cleanup

`fss-event delete policy-plan`, `policy-commit` and `policy-show` now preview,
adopt, inspect, replace and disable immutable per-sensor retention settings.
Each generation stores a positive minimum age, optional distinct-source byte
target, predecessor, principal, authority basis and the affected current inventory.
The exact adoption approval binds that complete record and its retained impact
plan. A policy mutation writes authority metadata without deleting media.

`retention-plan` and `retention-commit --policy sha256:...` inherit those exact
settings. Fresh cleanup requires the current enabled generation and forbids
inline overrides. The v4 selection binds the policy digest around unchanged
v1/v2/v3 selection bytes; nested wrappers refuse. Holds, young recordings,
unknown capture time, shared-evidence blockers and unmet byte targets preserve
the existing cleanup behavior. Each actual deletion still needs its own exact
approval. Interrupted deletion resumes its sealed original request, and completed
cleanup remains idempotent after a later policy revision.

The guarded `retention_policy` family and reserved object namespace prevent
generic writes from shadowing authority. Full history replay verifies every
revision and retained impact plan within explicit limits: 256 sensors, 1,024
revisions, 8 KiB per policy record, 64 MiB aggregate record/impact bytes and one
million ledger batch/delta entries per pass. Policy changes refuse during an
unfinished durable deletion. Cancellation while staging metadata leaves the
authority head unchanged and preserves the exact approval for cold retry.

This advances VIT-006 and FSS-037 for completed local file imports. It does not
supply continuous per-source/class rings, automatic enforcement or standing
authority over future evidence; those remain open. See the
[policy adoption and cleanup commands](docs/retention_cleanup.md#adopt-and-use-durable-per-sensor-settings).

**Validation:** sixteen new contracts are authored and independently source-reviewed:
eight real-import policy cases, four canonical policy/wrapper cases, two CLI parser
cases and two CLI process cases. Pinned formatting and whitespace checks passed
on the complete staged sources. The schema suite ran 64 cases: 63 passed and
one existing case was skipped. Native compilation/execution remain blocked by
the unchanged Asupersync SIGKILL described below; no native pass is claimed.

## UTC discovery across a complete native archive namespace

`fss query --target recordings --discover-catalogs yes` and MCP's
`discover_catalogs: true` now combine exact source scope with an independently
pinned retained clock and UTC interval. Callers can query the complete canonical
namespace without constructing a catalog list. The native owner verifies up to
4,096 windows and 1,024 pages under one allowance, including both namespace
observations, all catalog/member metadata, the clock join and final revalidation.

The namespace walker is shared with decode-tick discovery; complete clock joining
and UTC selection are shared with explicit catalog-set queries. Existing request,
inventory, row and decision encodings retain their original behavior. The response
binds the complete inventory and projects only selected catalog/window details.
Current protected deployment and deletion checks still cover every reference,
including unselected source leaves.

One retained clock annotates at most 64 windows. Every unannotated discovered
window remains a candidate under every UTC interval and consumes the same output
and byte-quote bounds. The native output ceiling is 64, and CLI/MCP retain 32;
excess required unknowns refuse the query. This implements exact-namespace UTC
discovery for VIT-008. Multi-clock correlation, media hydration, continuous
recording and production qualification remain open. See the
[operator form](docs/RECORDING_CATALOG_SET_QUERY.md#utc-discovery-without-manual-catalog-pins).

**Validation:** ten native and ten parser/MCP/CLI/context tests are authored and
source-reviewed. Pinned scoped formatting and whitespace checks passed. The schema
suite ran 64 cases: 63 passed and one existing case was skipped. All six
MCP selector/time modes were checked across 1,024 flag-presence combinations,
with exactly six complete modes accepted and no overlapping branches. Native
compilation still stops in unchanged Asupersync 0.5.0: a locked offline
metadata-only attempt with one Cargo job, explicit single-thread frontend,
backend and linker, no incremental compilation and zero debug information
received compiler SIGKILL before reaching FSS. No native pass is claimed.

## UTC review across native recording catalog pages

Native AVC/HEVC capture pages contain at most eight windows, while one retained
clock index can describe 64. Explicit UTC catalog-set queries now bridge this
boundary through the native reader, protected deployment context, CLI and MCP.
One through eight independently pinned catalog pages are validated as a complete
union against the pinned clock index before the UTC predicate is applied.

Duplicate windows retain every catalog membership and consume one output row and
hydration quote. Windows without clock evidence remain visible and consume the
same quotas. A single metadata allowance covers all pages, original window
descriptors, the clock index and final revalidation. Current deployment authority
and deletion checks cover the full reference union, including unselected windows.
No source media is hydrated by a metadata query.

`fss query --target recordings --catalogs` accepts the existing exact clock-root
and UTC interval pins. The native scan supports 64 descriptors; protected output
retains its 32-window cap. Existing singleton/decode-time query identities remain
unchanged. This advances VIT-008/FSS-068/GOAL-011 review functionality. Exact-source
UTC discovery is now available above; trusted physical coverage and production
qualification remain open.
See [the bounded query contract](docs/RECORDING_CLOCK_METADATA_QUERY.md#utc-selection-across-native-capture-pages).
Twelve native and five CLI/context contracts plus parser/MCP cases are authored
and source-reviewed. Native compilation and execution remain blocked as recorded
in the shared validation section below.

## Byte-target cleanup of retained file imports

`fss-event delete retention-plan` and `retention-commit` accept
`--max-retained-source-bytes` alongside the existing positive minimum age. Verified
complete input-file digests supply duplicate-aware accounting for one sensor.
Eligible imports are considered by latest possible capture end, then import
identity, and every proposed union passes existing hold, effect and deletion
admission checks. Unknown timing, source gaps, substantive omissions, recent
imports and blocked closures remain explicit. A target that cannot be reached
safely produces an unmet-byte deficit rather than expanding deletion authority.

The v3 selection binds source metadata, recomputable accounting and the exact
request for approval and durable retry; v1/v2 bytes remain unchanged. This
advances VIT-006's bounded cleanup requirement. Continuous recording rings,
automatic scheduling, live-capture retention and physical disk-space guarantees
remain open. See [the command and accounting scope](docs/retention_cleanup.md).
New native codec, cohort and CLI contracts are authored and source-reviewed;
native compilation and execution remain blocked as recorded below.

### Retention and UTC catalog-set validation — 2026-11-09

The two features add **37 Rust tests**: 16 retention cases and 21 UTC-set cases.
These are authored contracts, not executed passes. Independent source reviews,
the exact pinned formatter on all 23 changed Rust files, and whitespace checks
passed. The schema suite ran 64 cases: 63 passed and one existing case was skipped. Effective
base-plus-delta manifest digests matched all 35 covered changed files at the
combined feature commit `20d39ee1cfd221873e177cf0f3cba30c812db72b`.

After restoring the complete pinned `nightly-2026-08-31` toolchain, both attempts
below exited 101 because the compiler was killed with signal 9 while compiling
unchanged Asupersync 0.5.0. The second attempt emitted metadata only. Both used
the locked offline dependencies, one Cargo job, disabled incremental compilation
and zero dev/test debug information on the shared memory-constrained host.
Neither attempt reached compilation of the changed reference/CLI paths or
execution of their tests.

```sh
CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 \
  cargo test --locked --offline -j 1 -p fss-reference \
  --test agent_recordings_utc_set_contract --test agent_recordings_utc_contract

CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 \
  cargo check --locked --offline -j 1 -p fss-reference \
  --test agent_recordings_utc_set_contract --test agent_recordings_utc_contract \
  --test retention_cohort_contract
```

The compiler pin, Cargo manifests/lockfile, production dependency sources and
qualification gates were not changed. Native tests, CLI/MCP execution and full
local DSR qualification remain open; queued hosted workflows are not counted
as passes.

## Native retained-package quality evaluation

`fss-evaluate retained-package` now connects retained native package detections
and reconstructed tracks to the event evaluator. The caller pins one native class,
one labelled clip, a tracker recipe, and an explicit source-clock mapping. The
candidate policy uses each track's first actual confirmed observation and that
observation's assigned detector row, F32 score bits and capture instant. It does
not substitute a later maximum score or promote an earlier tentative observation.
All tracks remain accounted for, including tentative tracks and first confirmations
outside the selected subwindow; negative clips retain their observed-time denominator.

The native owner reopens the retained report and original source custody, binds
current privacy and the authority anchor, and independently rechecks both source
and complete candidate projection before returning. Both passes consume one
nonrenewing source-byte allowance. An internal existing-deployment open mode
preserves normal publisher housekeeping while skipping pending-effect reconciliation;
missing deployments are never initialized. The output binds exact model, graph,
head, tracker and evaluator generations. Evaluation does not publish events,
activate calibration, or dispatch effects. See [the command and exact profile](docs/EVENT_EVALUATION_CLI.md#evaluate-retained-native-package-tracks).

The initial profile admits one unzoned native class, at most 64 analysed frames,
128 tracks, 128 truths, 128 declared label gaps, 16,384 matching cells, 1 MiB of
projection and 1 MiB of JSON. Capture instants must be strictly increasing and
singleton-valued, with an explicit matching stream and clock. The selected window
must fit the authenticated sample hull; no cadence or final-frame duration is
invented. Scores remain uncalibrated and conditional on the retained detector
floor and NMS. Operator-declared capture hints and label coverage remain assumptions.

**Validation:** 32 native tests pass on the pinned nightly: 16 evaluator-budget
contracts (including 11 existing hand-computed evaluator cases) and 16 native-track
projection contracts. These embed the actual production evaluator, record types,
confirmation helper and projection sources; 11 duplicate embedded cases were
filtered. Eighteen additional tests are authored and source-reviewed but unexecuted:
seven native custody, four existing-deployment opening, three CLI parser and four
CLI process contracts. The unchanged Asupersync build limitation prevents the
full reference/CLI lane here; it was not retried and no gate or dependency was
weakened. Real-corpus quality, calibration, native integration execution and
production qualification remain open, as do FSS-076/FSS-080, TEST-MODEL-QUALITY-001
and GATE-050. See the [typed handoff](docs/SESSION_HANDOFF_2026-11-08_RETAINED_EVALUATION.json).

## Movie review across native RTSP windows and pages

Completed native AVC/HEVC window, catalog and catalog-page imports now feed
`fss-file select-movie` and `export-movie`, including source-timed lossless output.
One presentation interval can cross native storage boundaries while preserving
global sample indices, nonzero decode starts, signed composition offsets and
clipped picture durations. The existing shared native decoders, current privacy
masks, selected-only luma cache and durable output writer remain the owners.

Before releasing any selection, the reader revalidates completed custody, reads
and hashes the entire retained MP4, replays every original native window plus all
catalog roots/indexes, and requires the reconstructed MP4 to match byte-for-byte.
Missing, corrupt or deleted originals refuse even for an unselected later window
or an empty query. Original adapter/generation identity remains explicit.
`--max-origin-read-bytes` separately reserves replay reads before I/O: catalog/page
replay charges a conservative 4 MiB proof plus its complete original closure,
with a 132 MiB default/hard ceiling. Existing 32 MiB single-window and 128 MiB
catalog original limits remain unchanged. Subsequent decode reads/work never
refill at a window, page or random-access boundary. Catalog import still requires
adjacent decode intervals and identical initialization bytes; disjoint discoveries
are not combined automatically. See [cross-window review clips](docs/RTSP_CATALOG_IMPORT.md#review-clips-across-windows-and-pages).

**Validation:** all six native component contracts pass, including two new
AVC/HEVC cross-window cases using actual RTP reconstruction, mux/demux, native
decoders and the production movie materializer/timing/Matroska writer. They check
exact pixels, global indices, preroll exclusion, clipped durations and full query
gaps. Fixture concatenation mirrors the four-byte fragment sequence adjustment;
the private retained catalog joiner is not executed by this lightweight target.
Fourteen retained-custody contracts and five CLI process contracts, plus updated
structural/parser coverage, are authored but not compiled or executed. Earlier
full CLI checks stopped in unchanged Asupersync 0.5.0 metadata compilation with
SIGKILL; no new full build was attempted for these checkpoints. Independent source
reviews and scoped pinned formatting passed. No dependency or qualification gate
changed. Broad VIT-008/FSS-068/VIT-023 beads, remote grants, payment-zone attestations,
retained derivative delivery and release qualification remain open. See the
[typed catalog movie handoff](docs/SESSION_HANDOFF_2026-11-07_CATALOG_MOVIE.json).

## Native transformer normalization and GELU import

The opset-13 importer now executes decomposed LayerNorm and Erf-based GELU graphs
through new first-party F32 `Sqrt`/`Erf` primitives and bounded constant `Pow`
lowering. Square and cube admit only a rank-zero embedded F32 exponent exactly
two or three. Each source reduction, subtraction, multiplication, square root,
division and affine operation retains its own rounding and overflow behavior;
the importer does not replace these graphs with fused binary64 normalization.
Canonical graph and Safetensors export/reload preserve the original source pin.

The new primitives select a separately frozen **Model IR v2**. V1 graph bytes,
operator IDs/table, default builders and versionless lookup APIs remain unchanged.
Decoding rejects mismatched graph domains, versions, tables and operator membership.
Scalar, planned-scalar and optimized execution preserve the selected graph version;
receipts bind its actual operator-table identity. Logical work is bounded at eight
units per Sqrt element and 896 per Erf element, with explicit memory preflight and
the existing cancellation owner. See [the admitted numerical profile](docs/onnx_import.md#decomposed-normalization-and-gelu)
and [package import](docs/ONNX_PACKAGE_IMPORT.md).

**Validation:** 176 native tests pass on the pinned nightly: 22 library, 64 V1 IR,
eight V2 IR, 14 memory-planning, 22 unary execution, 13 attention, 13 Clip,
12 HardSigmoid and eight normalization/GELU import contracts. The execution tests
embed the actual production scalar, planned and optimized sources and the actual
Safetensors reader. Independent 100-digit numerical fixtures cover 183 nonnegative
F32 inputs and Erf odd symmetry; all backend result bits agree. Sixty-four repeated
embedded test instances were filtered after their first successful run.
The separate public receipt regression and modified legacy reference-crate version
probes are authored/source-reviewed but unexecuted because the unchanged Asupersync
dependency cannot be built in this workspace; it was not retried. Whole-package CLI
execution, a trained transformer model, real-corpus quality and production qualification
remain unverified. Broad FSS-138/FSS-139/FSS-076 and GATE-050 remain open. See the
[typed handoff](docs/SESSION_HANDOFF_2026-11-07_MODEL_IR_V2.json).

## Source-timed movie review clips

`fss-file export-movie --output-format gray-mkv --output-timing movie` now embeds
the selected MP4/MOV presentation intervals, including clipped first/last pictures,
in lossless grayscale Matroska. Every endpoint is independently converted with
checked integer arithmetic relative to the query start. The complete query duration
is declared before output, preserving leading, internal and trailing timestamp gaps.
Repeated/backward edits retain their selected movie order. No filler picture is
invented; a player's display during a gap remains player-defined.

The explicit mode is mutually exclusive with `--output-rate`; existing uniform
retiming remains available. The one-nanosecond profile admits at most 1024 pictures
and a query duration of `2^53` nanoseconds, ensuring an exactly represented Matroska
duration. A separate receipt domain binds the movie selection, full duration,
actual frame intervals, native receipts and screened pixels. Timing, whole-frame
quota, cancellation and write failures fence completion. Movie presentation time
does not establish capture time or UTC. See [the movie export workflow](docs/RETAINED_DECODE_WORKFLOW.md#exporting-an-exact-movie-time-selection)
and [the explicit-interval format](docs/LOSSLESS_MATROSKA_OUTPUT.md).

**Validation:** 50 native component contracts pass: six uniform framing, five
explicit-interval framing, eight movie timing, ten native movie materialization
and 21 stream contracts. All eight retained JPEG range regressions also pass.
An independent FFmpeg/FFprobe 6.1.1-3ubuntu5 comparison of the actual production
encoder verified all 1032 frames, 331372 luma bytes and every packet timestamp and
duration, covering gaps, one-nanosecond intervals, fractional cadence, odd dimensions
and the maximum duration. Native EBML tests independently verify the exact duration
field. Eleven movie-export CLI process contracts plus the parser contract are
authored but unexecuted. The standard CLI check and a supplementary single-threaded
compiler diagnostic both stopped at unchanged Asupersync 0.5.0 metadata compilation
with SIGKILL, before CLI source diagnostics. The initiating signal cause is unknown.
Source/API review found no concrete integration blocker; it is not execution proof.
No production dependency or qualification gate was changed. The existing H264
test-only dependency is retained alongside concurrent additions. See the
[typed timing handoff](docs/SESSION_HANDOFF_2026-11-07_MOVIE_TIMING.json) for exact scope.

## Durable webhook wire evidence and cold inspection

The shared native alert owner used by `fss-event alert` and canonical `fss commit`
now reserves bounded custody/history capacity before commitment, retires the socket,
publishes the exact request/response observation through the existing root-last
publisher and canonical reachability ledger, and only then records the local result.
A custody or result-append failure preserves the actual unresolved operation and its
recovery obligation; it never starts another send. The v2 dispatch approval binds
the fixed `local-root-last-exact-http-wire-v1` retention policy. Previously issued
v1 dispatch approvals must be regenerated through the existing preview workflow.

One immutable slot binds the site, operation and original prepared-record digest.
The original wire observation remains inspectable after terminal reconciliation
replaces the operation's latest proof digest. Decoding produces a separate read-only
type and cannot manufacture live recording authority. Source reads cannot consume
the reserved custody headroom; known object/root quota exhaustion refuses before
network commitment.

`fss-alert evidence --root DIR --site SITE --operation-id ID` verifies bounded
complete journals, root/manifest/child linkage, current spool bytes, verification
holds and retraction markers without opening a writer, creating locks, performing
restart recovery or accessing the network. Every metadata/read call is charged,
and observed files and absences are checked again before returning. Reports show
digests, byte counts and the historical observation-recorded flag; arbitrary
request/response bytes are excluded. Missing publication is explicit, while
corruption, incomplete histories, retraction and detected changes refuse.
These are bounded observations, not an atomic filesystem snapshot or provider
authentication. See [native dispatch](docs/NATIVE_ALERT_WEBHOOK.md) and
[alert lifecycle](docs/alert_lifecycle.md).

**Validation:** 21 focused contracts are authored: eight core crash/custody cases,
three atomic spool headroom cases, eight CLI/cold-reader cases, and two borrowed
cleanup-authority cases. Pinned formatting and source/API reviews completed.
These new paths have not been compiled or executed in this session: required
`asupersync 0.5.0` compilation received SIGKILL both during the webhook build and
a bounded single-worker metadata-only check. No further dependency build was
attempted after the workspace interruption. Separately, the native activation
targets passed all 57 tests (Clip 29; HardSigmoid 28), with the provenance assertion
corrected to compare parameter tensors while preserving distinct source-bound
artifact digests. This feature remains implemented, not production-qualified;
the broad FSS-085/FSS-086 and GATE-060 beads remain open.

## Complete native recording archive discovery

`fss query --target recordings --discover-catalogs yes` and MCP
`query` with `discover_catalogs: true` now discover every canonical catalog page
in one explicitly selected AVC/HEVC source and decode-clock namespace. The caller
no longer needs every catalog slot/root pair. A narrow interval can query an
archive of up to 4,096 windows and 1,024 pages while selecting at most 32 windows
through the protected CLI/MCP path. See
[the archive discovery contract and usage](docs/RECORDING_ARCHIVE_DISCOVERY.md).

The reader verifies the complete contiguous window/page sequence, all member
metadata and all referenced deletion markers with one shared allowance. An
unindexed tail, corrupt unselected page, observed membership change, exhausted
budget or incomplete selected result refuses the whole query. It never invokes
archive recovery or reads source media. Current deployment reads bracket that
observation, preserve protected hypotheses/obligations, and apply committed
deletion restrictions to the complete reference union, including unselected
sources. The response expands only selected windows and their supporting pages;
the full inventory remains digest-bound. Empty metadata and indexed gaps retain
explicit unknown physical presence, source availability and trusted UTC.

**Verification:** 44 focused contracts are authored across namespace publication,
native discovery, current deployment context, CLI grammar/MCP dispatch and actual
CLI processes. They include real synthetic AVC/HEVC archives of 130 windows over
three normal pages and a real authorized fixture import/deletion. Scoped pinned
rustfmt and source reviews pass. All fourteen MCP tool schemas validate under
Draft7 and Draft2020-12; 55 query acceptance/refusal cases pass under each draft.
Native execution remains blocked: the fresh pinned-toolchain baseline build was
SIGKILLed while compiling unchanged Asupersync0.5.0, before recording targets
were reached. A separate scoped metadata-only check was stopped during unchanged
`bincode-next 3.1.1` dependency checking after more than three minutes without
observable log or artifact progress. That check is inconclusive; none of the
requested FSS targets completed typechecking and no new native tests executed.
No live-device validation or release qualification is claimed. See the
[final verification handoff](docs/SESSION_HANDOFF_2026-11-07_RECORDING_DISCOVERY.json).
VIT-008 remains open for broader footage-plane functionality.


## Native export of selected MP4/MOV movie intervals

`fss-file export-movie` now connects authenticated movie-time selection to native
AVC/HEVC decode and private PGM, MJPEG or lossless gray-Matroska output. It decodes
every prerequisite span through EOF, caches only requested current-mask luma,
and emits the exact presentation occurrences, including repeated/backward edits.
Coding order, decoder display order and edited movie order remain distinct.
Missing desired HEVC RASL output refuses the complete export before file creation.

One decode-work budget and one pre-I/O source-read owner cover all spans; separate
bounds cover 1024 aggregate coded samples, 1024 output occurrences, selected luma
(default 64 MiB / hard 256 MiB), JPEG encode work and whole output bytes. Original
custody is verified before selection; exact source/query/edit/gap/receipt/pixel
pins enter the ordered movie lineage digest. Output completion follows full source
traversal and durable writer finalization. The metadata-only `select-movie` command
is unchanged. Uniform gray-Matroska output explicitly retimes the selected frames;
source movie durations/gaps remain exact report metadata.

This advances VIT-008/FSS-068 and local review output under VIT-023. Remote reviewer
grants, payment-zone attestations, derivative custody/expiry and delivery remain
open. See [the movie-time export workflow](docs/RETAINED_DECODE_WORKFLOW.md#exporting-an-exact-movie-time-selection).

**Validation:** ten native `movie_output_contract` tests pass on the pinned nightly,
using actual MP4 demux, production sample drivers, native AVC/HEVC, the exact movie
materializer and lossless Matroska writer. Real AVC selection `[3,1]` is checked
against the frozen I420 oracle; HEVC success and selected skipped-RASL refusal,
repeated/backward edits, sparse source indices, memory limits, pin/plan failures,
cancellation and lineage are covered. Eight complete CLI process contracts plus
one parser contract are authored. A one-job, locked/offline production CLI check,
with debug/incremental disabled and a 6 GiB virtual-memory cap, ended when the
unchanged Asupersync 0.5.0 metadata compiler received SIGKILL (Cargo exit 101),
before the CLI was reached. No source diagnostic was emitted and the signal's
cause is not established. Process/custody/privacy-storage/durability execution
and release qualification remain unverified. No production dependency or gate
was changed; the CLI test oracle adds only the existing first-party H264 dev edge.

## Bounded retained JPEG/MJPEG review ranges

`fss-file decode`, `read-decoded` and `verify-decoded` now accept
`--segment-count 1..1024` for retained MJPEG recordings. A complete range is
admitted against retained source bounds before the first frame publication.
PGM, MJPEG and lossless gray-Matroska output share one cancellable decode/replay
allowance, one encode allowance, one selector and one output owner across the
range. Current custody/privacy checks and individual frame receipts remain in
place; source-time exclusions still require loading and validating every frame.

Only successful full traversal can finalize the selection and output. Missing or
corrupt later frames, stale privacy bindings, exhausted budgets, dimension drift,
cancellation and write/sync failures never certify an earlier prefix as a complete
range. Individual completed frame publications and private partial files may remain.
Single-frame behavior is preserved, and multi-frame `--receipt-out` refuses because
the existing option denotes one frame receipt. See
[the retained JPEG range workflow](docs/RETAINED_DECODE_WORKFLOW.md#bounded-retained-jpeg-ranges).

**Validation:** all eight tests in `file_jpeg_range_contract` passed on the pinned
nightly: six new range/composition cases and two existing EBML unit cases. They run
the exact production range owner, JPEG encoder/decoder, window selector and lossless
stream core, checking exact samples, ordering, cumulative limits, excluded corrupt
tails, empty/ambiguous windows, dimension changes, cancellation and preflight bounds.
Seven full CLI process contracts and one parser contract are authored. Complete
CLI process validation and Clippy have not completed in this session; the component
run does not establish retained-store, current-policy-storage or filesystem-sync
integration. Independent source/API reviews found no concrete blocker.

## Restored model and lossless media verification

At baseline `ef7972ad2f773fecc501a907dbc2f87bda21c8fa`, native execution passed
72 focused container tests (50 library, six framing, sixteen streaming) and all
36 tests in `onnx_batch_normalization_execution`. The model target includes twelve
InstanceNormalization contracts, eight BatchNormalization contracts and sixteen
included executor tests. These completed runs supersede the earlier pending-native
notes below for those exact components; they are not whole-workspace qualification.

An independent FFmpeg/FFprobe 6.1.1-3ubuntu5 comparison then decoded output from the
actual production Matroska framing/writer: all 2,078 frames and 40,626 sample bytes
matched, along with every packet timestamp, duration and count. Five cases covered
fractional cadence, integer rounding, both admitted rate extremes and every gray
sample value with odd row widths. See [the measured scope and binary identities](docs/LOSSLESS_MATROSKA_OUTPUT.md#completed-production-encoder-comparison).
No foreign decoder was added to production. Full CLI and release qualification
remain separate from these focused native and interoperability results.

## Queries across pinned recording catalogs

The reference recording query now accepts one to eight explicitly pinned AVC or
HEVC catalogs in the same exact sensor, stream generation, historical anchor and
receive/decode-clock scope. One shared metadata allowance and final revalidation
cover every catalog and member. Identical recording windows retain all immutable
catalog memberships while sharing one result row and whole-window byte quote.
Indexed gaps come from the interval union; conflicts or incomplete observations
refuse the entire request.

`fss query --target recordings --catalogs slot=root,...` and the MCP `query`
`catalogs` array use the same native path and existing AOP-005 response envelope.
Current deployment context brackets the archive read, and committed deletion of
any referenced source, including an unselected member, refuses discovery. Current
hypotheses, obligations, explicit uncertainty and H0-only metadata handles remain
in the protected response. CLI output is bounded to 32 unique windows and 256 KiB;
no successful prefix is emitted on quota or final-validation failure.

This advances VIT-008 (`fss-vit-je36t.8`) while leaving global archive discovery,
cross-clock/UTC catalog sets, source-media hydration, continuous operation and
live qualification open. See [the exact API, CLI and MCP contract](docs/RECORDING_CATALOG_SET_QUERY.md).

**Validation:** 30 new native contracts are authored: 14 catalog-set, nine
current-deployment, two CLI grammar, two MCP dispatch and three actual CLI process
cases. Scoped pinned-toolchain formatting, independent source review and the
changed-file unsafe-prohibition check pass. The MCP schema passes 299 acceptance
and refusal checks under each of JSON Schema Draft 7 and Draft 2020-12, and the
complete discovery response remains within its native parser bounds. The exact
pinned-toolchain native test build was killed (SIGKILL) while compiling unchanged
Asupersync 0.5.0, before the new recording targets were reached. Those native
contracts remain unexecuted; no release or live-device qualification is claimed.

## Webhook deadlines after source validation

Native webhook dispatch now retains the monotonic timestamp returned by its
explicit authority owner. After event/source-health reads, the connection timeout
uses the remaining interval from the final admitted sample. Slow validation can
no longer leave the blocking connector with the older, larger timeout allowance.
Reversed or expired successful owner samples refuse before socket I/O.

Successful commitment and local observation recording use the checked owner
timestamp. Post-I/O samples are retained even when the socket operation fails.
The existing original deadline, separately reserved cleanup allowance, one-time
network charging and indeterminate-effect recovery remain in force. The stale
event helper's automatic-cancellation timestamp API is outside this correction.
See [the transport and authority contract](docs/NATIVE_ALERT_WEBHOOK.md).

**Validation:** five regression contracts are authored. Injected connector cases
perform no networking and check an exact seven-nanosecond remainder, zero I/O on
expiry or invalid clock samples, post-error evidence and refreshed journal times.
The native owner case checks measured time, one debit across revalidation and
bounded cleanup. Independent source review found no concrete blocker; native
compilation, formatting, Clippy and test execution remain pending while the
execution workspace is unavailable.

## Native ONNX bounded activations

The opset-13 importer now lowers Clip-13 for static F32 tensors from scalars
through rank eight, including omitted bounds, empty optional input slots,
constant or runtime scalar bounds and inverted intervals. ReLU6 graphs with
bounds zero and six can now use the native import/export/execution path.
The finite-input lowering preserves bound bits on ties, including signed zero,
and compares opposite extrema without overflowing an unselected arithmetic
branch. It uses only frozen operators and one four-byte generated scalar.

HardSigmoid-6 adds separately rounded F32 multiply/add and zero-to-one saturation.
Its coefficient admission proves that the full finite F32 input domain cannot
overflow either affine intermediate. Defaults and one-sixth slopes support
exported HardSwish compositions through an ordinary following Mul. The fixed
expansion adds fifteen nodes and twenty scalar parameter bytes. Raw HardSwish
and newer opsets remain outside this closed profile.

The entire expansion is admitted before helper allocation: one, seven, ten or
thirteen nodes for zero, lower, upper or both bounds, with at most twice the input
element count in an intermediate. Existing source custody, cancellation,
deterministic work charging, canonical reload and importer identity remain in
place. Low-level runtime operands must be finite; an imported runtime bound
still needs a resolved binding under the existing camera-package contract.
See [the supported profile](docs/onnx_import.md).

**Validation:** 25 execution and artifact regression contracts are authored across
`onnx_clip_execution` and `onnx_hard_sigmoid_execution`, with scalar and optimized
execution, optional/runtime bounds, affine rounding and overflow boundaries,
signed zeros, extrema, composition, resource limits and cancellation coverage.
The new slice has received independent source review. Native compilation,
rustfmt, Clippy and test execution remain pending: compiler processes were terminated
with SIGKILL before the execution workspace became unavailable.
This does not qualify a trained model or close the full FSS-138 work package.

## Native ONNX learned spatial upsampling

The opset-13 importer now admits static NCHW ConvTranspose with constant grouped
filters, optional constant/runtime bias, dilation, stride, output padding and
explicit or automatic output sizing. This enables learned decoder/upsampling
blocks through the existing native Conv2d and layout kernels. Filters are
channel-transposed within groups and spatially reversed; input gaps use a true
zero scalar expanded through logarithmic Concat helpers. No image-sized parameter,
foreign runtime, new dependency or frozen operator ID is introduced.

Complete helper/value/parameter costs and intermediate tensor sizes are admitted
before expansion. Work, cancellation, generation, output-shape and runtime budget
checks remain active. Shared source weights survive artifact export when another
graph consumer needs them. Runtime filters and negative inferred padding refuse;
native ordered F32 arithmetic defines rounding and overflow. See
[the supported profile](docs/onnx_import.md#learned-spatial-upsampling).

**Validation:** all twelve new `onnx_conv_transpose_execution` contracts passed on
`nightly-2026-08-31`, running actual scalar and optimized executors and canonical
graph/Safetensors reload. An independent binary64 scatter oracle covers asymmetric
filters, grouped/multibatch data, dilation, padding, crops and output sizing. Other
cases cover shared Constant filters, runtime bias, Conv/ConvTranspose/Sigmoid
composition, nonfinite-independent zero insertion, malformed graphs, exact limits,
every importer cancellation checkpoint, executor budgets/generations and helper
name collisions. `cargo check --locked --offline -p fss-model-ir` also passed.
This establishes the focused implementation contract, not trained-model quality,
general ONNX compatibility, full CLI qualification or production release readiness.

## Lossless playable local decoded output

`fss-file` now exposes `--output-format gray-mkv --output-rate NUM/DEN`
for current-policy-screened JPEG output and native AVC/HEVC ranges. JPEG
decode/reopen/replay and selected video frames share a bounded streaming owner.
The single progressive Matroska Y800 track preserves every luma sample without
recompression, inferred range conversion or another image-sized buffer.
Playback uses an explicit reduced rational cadence; each absolute nanosecond
boundary is calculated independently, with no accumulated rounded-period drift.

The existing source-time window selects frames before output. Selected playback
starts at zero; capture timestamps and gaps remain in separate source/window
receipts rather than being asserted as the playback timeline. Native decoding
still reaches successful range EOF before completion. Current source/privacy
checks, sealed decoder receipts and independent luma pins remain enforced.

Complete-frame byte admission precedes file creation. Headers and samples share
the 64 MiB default / 256 MiB maximum allowance; the frame/range ceiling and fixed
source closure also bound linear hashing work. Writes and hashing checkpoint in
4096-byte chunks. Quota, pin, shape, cancellation, partial-write or sync failure
fences completion, including after earlier frames reached the private file.
Only successful source EOF, selection and file sync allow a completion report;
the existing Unix owner additionally syncs and checks the pinned parent.
No overwrite or shorter-prefix success is introduced.

Separate SHA-256 identities bind exact media bytes and ordered derivation.
The encoder identity includes the writer, framing core and EBML helper; its
receipt binds source order, screened pixels, dimensions, requested cadence and
final accounting. The local derivative remains unpublished. This completes a
usable timed, lossless output path; VIT-023 remains open for actual FLDT grants,
payment-zone protection attestations, expiring derivative custody and authorized
recipient delivery. See [the CLI, profile and receipt contract](docs/LOSSLESS_MATROSKA_OUTPUT.md).

**Validation:** 24 container/stream contracts and eight CLI contracts are authored:
eight core cases, sixteen writer cases, six native-video process cases, one
retained-JPEG decode/reopen/replay case and one closed rate-grammar case. They
cover exact masked samples, rational timing, ordered lineage, quotas, lazy
creation, short/failed writes, cancellation, current masks, source-time selection
and late refusals. Independent source reviews found no concrete API or assertion
blocker. These new files have not compiled, formatted or run while the execution
workspace is unavailable. The completed 114-test baseline and separate 105-sample
format feasibility probe below do not qualify this final production path.

## Native ONNX instance normalization

The opset-13 importer now lowers InstanceNormalization-6 for static positive F32
`[N,C,D1,...]` tensors of rank three through eight. Each batch/channel pair uses
independent spatial population statistics; exact `[C]` scale and bias may come
from initializers, Constant nodes, runtime inputs or earlier runtime outputs.
The lowering emits five existing native operators: spatial LayerNorm, two affine
Reshapes, Mul and Add. It adds no operator IDs, generated weights or dependencies.
Two distinct constant affine vectors occupy `8*C` bytes, independent of image area.

Complete helper/value admission, existing work and cancellation budgets, source
name collision protection, canonical graph/weight reload and source-bound importer
identity remain enforced. The omitted ONNX epsilon preserves the exact binary32
default. Statistics follow native ordered F64 population calculations; normalized
values round to F32 before separate F32 affine operations. Nonfinite rows and
overflow retain the native executor contract. This extends usable normalization
compositions without qualifying an unprovided trained model.
See [the admitted profile and numerical scope](docs/onnx_import.md).

**Validation:** twelve new execution/artifact contracts are authored, and the eight
existing BatchNormalization cases now share actual scalar and optimized execution.
Coverage includes an independent pairwise-variance oracle, batch/channel isolation,
ranks and extrema, runtime affine values, grouped normalization, a convolutional
normalization/resampling/dense chain, malformed inputs, exact budgets, cancellation
and source-name collisions. Independent source reviews found no concrete blocker.
Native compilation, rustfmt, Clippy and execution of this new slice remain pending
because the execution workspace is unavailable. The 71 completed model baseline
tests below precede this addition.

## Lossless grayscale Matroska framing

The new first-party `fss-container::matroska_gray` module frames unchanged,
packed gray8 samples as one progressive Matroska Y800 video track. It uses fixed
256-byte initialization and 64-byte frame-prefix storage, without allocating or
copying an image, changing sample values, seeking, or adding runtime dependencies.
One finite Cluster/BlockGroup per frame carries an explicit duration.

Playback cadence is explicitly selected as a bounded rational rate. Absolute
nanosecond boundaries are floored independently, so fractional frame periods do
not accumulate rounding drift. This is presentation timing, not inferred capture
time or UTC. The source owner still enforces privacy, source/window lineage,
aggregate budgets, cancellation, partial-write fencing and durable completion.
The decoded-output CLI consumes this core while preserving its existing source,
privacy, cancellation and durability ownership. Neither the core nor the local
CLI completes VIT-023's grant-bound, attested, custody-tracked reviewer delivery.
See [the profile and remaining authority boundary](docs/LOSSLESS_MATROSKA_OUTPUT.md).

**Validation:** six public contracts and two internal EBML cases are authored;
the new Rust has not compiled or run because the workspace disappeared during
its first write. Independent source audits found no concrete layout/API blocker.
A separate pre-outage 7x5, three-frame feasibility prototype was decoded by pinned
FFmpeg with all 105 samples exact and explicit packet timestamps/durations.
That probe did not execute the recovered production writer.

## Restored native model and media execution

The exact published `edc1bb01247c341939a0fadbafdcb67f11537320` source passed
**114 focused native tests**: 43 encoder/stream/window contracts and 71 model
attention/broadcast/activation/nearest/linear-resize contracts. This establishes
the earlier recovered source-window and bilinear implementations' focused
execution, including actual scalar/optimized executors and artifact reload.

Later scoped formatting and targeted Clippy passed in the working tree. Five
encoder-test lint issues were repaired with a type alias and exact array chunks.
The workspace then disconnected; inaccessible formatter-only layouts were omitted
from recovery. The recovered test repairs still need exact-byte reruns. A full
CLI check was SIGKILLed in unchanged fss-core before CLI diagnostics, so no full
reference/runtime or process-level qualification is established. New Matroska and
InstanceNormalization work is separate from these completed baseline runs.

## Bounded bilinear ONNX feature-map resampling

Static NCHW Resize-13 now admits linear interpolation with half-pixel, PyTorch
half-pixel, align-corners and asymmetric coordinates. Original F32 scales and
sizes ratios retain their exact rational coordinates; separately rounded F32
coefficients feed a fixed separable multiply/multiply/add order. Edge clamping,
singleton modes and exact copy-only grids have explicit semantics.

The importer lowers through existing Slice, Concat, Reshape, Mul and Add operators.
Arithmetic index runs and bounded residue phases compact common feature-map scales
without constructing dense interpolation matrices. A shrinking axis runs first in
mixed resizing, keeping each intermediate tensor within the larger input/output
element count. Output axes are bounded to 4,096 coordinates, and coefficient storage
is at most eight times the sum of output axis lengths: 65,536 bytes at the ceiling,
independent of batch and channel counts.

Complete helper, named-value and parameter costs are checked before emission.
Existing graph, tensor, work, cancellation and inference budgets remain enforced.
The source-bound importer identity includes both new modules; frozen native operator
IDs and runtime dependencies remain unchanged. Cubic, ROI cropping, antialias and
unadmitted coordinate modes remain explicit refusals. General interpolation follows
the specified F32 operations, without a cross-backend bitwise equivalence claim.
See [linear resampling and numerical scope](docs/onnx_import.md#linear-spatial-resampling).

**Validation:** ten real scalar/optimized execution and artifact-reload contracts,
six standalone planner cases and two coefficient-rounding cases are authored.
The execution cases include an independent four-neighbor binary64 oracle and a
Conv -> Resize -> AveragePool -> Gemm graph. Fifteen existing nearest cases remain.
Independent source reviews found no concrete production API, coordinate, topology
or admission-count blocker. The environment became unavailable before the new Rust
could be compiled or formatted, so these tests have no native pass result. Earlier
32-test attention/broadcast/activation results apply to their separate checkpoint,
not this addition or a qualified trained model.

## Conditional source-time windows for local decoded output

The decoded-frame CLI now accepts paired `--output-window-ns START:EXCLUSIVE_END`
and `--output-clock-basis BASIS` options with an output file. JPEG decode/reopen/replay
and native AVC/HEVC output share a pure bounded selector. Closed capture intervals
must lie wholly inside or outside the requested half-open range; a straddling
uncertainty interval refuses the entire operation. Missing capture-time provenance
cannot be promoted by choosing a broad window. Current file-import hints remain
explicit operator assumptions on the retained estimated clock.

The native decoder still processes required IDR/IRAP dependencies through successful
range EOF. Excluded frames never reach the output writer or JPEG encoder, and their
pixel-plane receipt hashes are not needed. A fixed 1024-bit duplicate map and constant
running digest state preserve display order, exact clock/source scope, independent
capsule pins and nonrefillable source bounds. The request and ordered selection
digests are distinct from media, custody and coverage claims. Empty selections,
cancellation, incomplete owner counts and any prior refusal cannot produce completion.
Completion is reported only after the owning output writer succeeds and syncs.

This implements local conditional trimming, without embedded playback timing.
Full VIT-023 remains open for FLDT grants, payment-mask attestation and custody
publication. Lossy JPEG still does not prove exact reconstructed mask pixels.
See [the source-time workflow](docs/RETAINED_DECODE_WORKFLOW.md#source-time-windows-for-decoded-output).

**Validation:** twelve pure-core and five CLI contracts are authored, including
signed bounds, uncertainty, unknown time, all clock bases, source/order drift,
bounded duplicate detection, selected JPEG work and late refusal. The pure-core
attempt returned exit 101 after its last visible fss-core compilation; its diagnostics
became inaccessible with the execution workspace, so neither a passing run nor its
failure cause is established. The separate full CLI build was SIGKILLed in unchanged
Asupersync. Final recovered-source formatting, native and process execution remain
pending; static source review is not execution evidence.

## Exact integer JPEG transform factorization

The native JPEG encoder factors the Q14 transform by mirrored input symmetry:
22 integer multiplications per one-dimensional pass replace 64, reducing the
two-pass block from 1,024 to 352. Exact DC, rounding, output bytes, block-work
charges and cancellation boundaries are preserved. The original matrix path is
retained as a test oracle, with basis checks and 56,064 adversarial block/quantizer
comparisons. Source identity and its hashing charge change with the new source.

**Validation:** the exact published baseline passed 29 scoped native contracts.
The optimized working tree passed 31; all 128 synthetic JPEG streams matched the
baseline bytes, Pillow decoded all 128 and FFmpeg independently decoded 16.
The maximum native-versus-independent sample difference was two. A separate
release block prototype was faster in all six alternating measurements; the
complete 1080p encoder A/B was interrupted and has no completed throughput result.

The workspace became unavailable again. The substantive transform was recovered
through GitHub; inaccessible formatter-only layouts in other files were omitted.
Final recovered-source formatting and native reruns remain pending. Clippy was
SIGKILLed in unchanged fss-core before encoder diagnostics. These observations do
not establish release, timing, custody or pixel-exact mask qualification.
See [the encoder profile and evidence scope](docs/NATIVE_JPEG_ENCODING.md).

## Native attention import correction and resumed execution

The pinned native attention tests exposed a protobuf admission error: a correctly
typed empty ONNX INTS attribute can omit its repeated payload field entirely.
The importer now admits that canonical empty-list encoding, including ReduceMean's
reduce-all axes case, while preserving type and mixed-payload refusals. Empty and
packed-empty encodings have an execution/artifact equivalence regression. The
practical-token test also now counts the existing Gemm alpha/beta parameters.

**Validation:** 13 attention, 10 broadcast and nine LeakyRelu contracts passed on
the pinned nightly with locked offline dependencies. These exercise actual scalar
and optimized executor source and canonical artifact reload without compiling the
unrelated asynchronous runtime. Scoped formatting checks passed. The unchanged
Asupersync dependency was still terminated by SIGKILL in the full CLI check; this
does not qualify the complete reference application or a trained model artifact.

## Privacy-screened local MJPEG output (2026-11-07; native execution pending)

`fss-file decode` now accepts `--output-format mjpeg` for retained JPEG and
native AVC/HEVC ranges; retained JPEG `read-decoded` and `verify-decoded` can
produce the same derivative. PGM remains the default. Explicit quality, one
nonrefillable encode-work allowance and an aggregate output-byte ceiling govern
the complete request. The two-billion-unit default covers the conservative encode
work bound for eight 1080p grayscale frames; independent byte ceilings still apply. The existing decode owner supplies current privacy-screened
luma and the exact sealed frame receipt; no raw-source bypass is introduced.

The stream core encodes one frame at a time, creates the protected output only
after the first complete JPEG fits, and keeps bounded writes with finite
interruption handling. Any encoding, write, cancellation or path refusal fences
the entire stream. Final stream and ordered lineage digests are reported only
after flush and sync. Lineage binds source-frame receipts, screened pixels,
encoded frames, configuration and work, so equal JPEG bytes from different
sources retain distinct histories. Finalization reuses the encoder identity
already sealed under the work allowance, and frequent cancellation probes retain
current-owner checks without taking the diagnostic checkpoint mutex per byte.

This is a lossy grayscale JPEG frame stream, with display order but no embedded
frame rate or UTC. A single-frame output is a standalone JPEG. Existing local
decode/output authority applies; this does not complete VIT-023's grant-bound,
time-trimmed, custody-tracked reviewer clip or pixel-exact post-JPEG redaction.
The native AVC/HEVC frame receipts are unpublished derivations of retained
source custody. See [the workflow](docs/RETAINED_DECODE_WORKFLOW.md).

**Validation:** eight independently runnable stream-core contracts, five runtime/
process contracts and one closed-grammar unit test are authored. They cover
actual native encoding, exact quotas, shared work, source pins/order, lazy
creation, partial/zero/interrupted writes, failure fencing, aliases, masks and
cancellation. None ran: the test request failed before process creation when the
execution workspace disappeared. Final published-source compilation, formatting
and native/process execution remain pending. Independent source review found no
concrete encoder or consumer API blocker; it is not an execution result.

## Static attention selection and pooled features (2026-11-07; native execution pending)

The opset-13 importer now admits runtime F32 `Gather` with bounded static INT64
scalar/vector indices and `ReduceMean` with static axes. These join existing
batched MatMul, Transpose, Softmax and dense operations to import packed Q/K/V
selection, attention, residual, token pooling and feature-head graphs.

Gather preserves selected F32 bits, including repeated/negative indices and
scalar-versus-vector rank behavior. Consecutive ascending indices share a Slice;
at most nine native helpers cover the existing one-to-eight-index profile.
The separate INT64 shape-program Gather remains unchanged. ReduceMean uses two
through five frozen operators, one column of exact ones and an exactly represented
divisor. It visits reduced coordinates in row-major order with F32 accumulation
and division; finite inputs can overflow that sum. No higher-precision repair or
external-oracle bitwise equivalence is claimed.

Both conversions preflight complete helper, tensor, name and parameter expansion,
preserve existing runtime budgets and cancellation, and bind their new sources
into importer identity. Frozen operator IDs, canonical IR encoding and dependencies
are unchanged. See [the admitted profile](docs/onnx_import.md#static-attention-selection-and-pooled-features).

**Validation:** twelve authored contracts include real scalar/optimized execution,
canonical graph and Safetensors reload, independent coordinate/reduction oracles,
a two-batch/two-head attention fixture with an independently bounded binary64
comparison, practical token-count admission, refusals and resource/generation/
cancellation cases. None ran: the execution workspace became unavailable before
Cargo could start. Final recovered-source formatting, native tests and prior
importer regressions remain required. This is an implemented import slice, not
a trained detector, embedding-quality or full RF-DETR qualification.

## Native bounded JPEG encoder (2026-11-07; native execution pending)

The new first-party `fss-codec-jpeg-encode` crate produces complete baseline JPEG
derivatives from independently pinned, tightly packed grayscale or RGB pixels.
RGB uses explicit full-range Y/Cb/Cr 4:4:4; exact DC and fixed integer Q14 AC
transforms, quality-scaled quantizers, canonical Huffman tables and edge repetition
make the output deterministic. No metadata is forwarded and no foreign runtime
or new external dependency enters production.

The encoder has separate hard dimension, pixel, output-byte and cumulative work
ceilings, bounded fallible output growth, cancellation probes and payload-free
failures. Each completed result binds input pixels, encoder source generation,
configuration, output bytes and charged work. It buffers one encoded frame and
fixed block scratch, without a second full-image color buffer. The independent
crate leaves all existing JPEG decoder source and replay identities unchanged.

This supplies the missing native compression foundation for review derivatives
(VIT-023 / DOC-052 / FSS-115). Quality 100 remains lossy. A pixel digest is not
source custody, and masking before JPEG encoding does not guarantee exact black
pixels after lossy reconstruction. FLDT grants, current payment-zone attestations,
time-trimmed custody publication and a qualified reviewer clip remain open.
See [the encoder contract](docs/NATIVE_JPEG_ENCODING.md).

**Validation:** locked offline workspace metadata resolved successfully before the
execution workspace became unavailable. Twenty-one encoder contracts were authored,
but the outage prevented a native test process from starting. Source was recovered
through the GitHub connector from recorded edits; formatting and native execution
of the final published bytes remain required. Independent synthetic FFmpeg/Pillow
verification was prepared but did not run. No native test pass or release
qualification is claimed for this extension.

## Static ONNX Expand and Tile (2026-11-07; targeted native validation passed)

The opset-13 importer now lowers bounded static F32 `Expand` and `Tile` from scalar
through rank eight into existing Reshape and two-input Concat operators. Expand uses
right-aligned multidirectional broadcasting, including lower-rank shape controls and
requested dimensions of one. Tile repeats complete axis blocks with an exact-rank INT64
control. Static initializers, Constant nodes and admitted shape programs are supported;
dynamic, negative, zero-sized, incompatible or over-budget controls refuse explicitly.

Binary prefix construction uses logarithmic helper counts per repeat factor and introduces
no numerical parameters. Every intermediate fits within the admitted final tensor size;
aggregate nodes, values, reserved names, work, cancellation and runtime memory limits
remain enforced. Copies preserve finite F32 bits, including signed zeros and subnormals.
The new source participates in importer identity; no frozen operator or dependency changed.
See [the importer profile](docs/onnx_import.md).

**Native validation:** the new target passed all 26 tests: ten authored import/artifact
contracts and sixteen included unchanged scalar/optimized executor tests. After a comment
clarification changed source identity, the exact final source rebuilt and all ten authored
cases passed again. The nine authored LeakyRelu contracts also passed against that final
combined importer/exporter. These runs exercise real production executors, independent
coordinate oracles, canonical IR/Safetensors reload, scalar/ranks 0-8, large logical outputs,
full block repetition, exact quotas, helper-name collisions and cancellation. Independent
source review and scoped formatting passed. These are scoped model results, not full
repository qualification. The broader native recording/retention/CLI check remains blocked
by the unchanged Asupersync compilation resource failure described below.

## Conditional UTC recording metadata lookup (2026-11-07; native execution pending)

The native archive query now accepts an independently pinned catalog and retained clock
index, reconstructs their canonical metadata and returns whole-window candidates for a
half-open Unix-nanosecond request. Every clock row must match the catalog before filtering.
Windows without clock evidence remain explicit, consume the same output/quote budgets and
cannot be excluded by time. Both complete closures, member slots and metadata are checked
under one nonrefillable read allowance and revalidated before return.

A separate sealed metadata type preserves the distinction from original packet replay.
NTP assertions, completed read brackets, signed clock correction, drift and lifetime are
retained conditions; trusted UTC, camera exposure time, source availability and physical
coverage remain unknown. The protected deployment wrapper brackets the read and checks
current deletion authority over both complete closures. The earlier tick query now also
checks source children and unselected members against deployment deletion authority.
See [the native UTC metadata contract](docs/RECORDING_CLOCK_METADATA_QUERY.md).

Fifteen native adversarial contracts are authored. Two fresh checks of the unchanged
production dependency closure, including the recorded serialized low-memory configuration,
were killed compiling Asupersync 0.5.0. Native UTC, earlier recording/retention integration
and final CLI/MCP execution remain unverified; no qualification gate is weakened.
The existing `recordings` target now exposes this read through canonical CLI and MCP.
The complete UTC flag set is mutually exclusive with decode-tick bounds; all exact source,
catalog and clock pins remain mandatory. Nanoseconds cross MCP as canonical decimal
strings. H0 clock metadata joins catalog/window handles, and protected situation cells,
proof pointers, shared budgets and refusal semantics are preserved. Clients cannot change
the server's archive/deployment roots or principal. Existing tick identities are unchanged.
Three parser, two MCP adapter and five real-process/context contracts are authored, and
47 standalone MCP schema admission/refusal cases passed. Five tests against the unchanged
native JSON parser also passed, including the complete 14-tool discovery response within its
existing byte/node/depth limits. Neither check replaces full Rust transport execution. See [usage](docs/AGENT_NATIVE_RECORDING_QUERY.md). VIT-008/015/019 remain open.

The earlier LeakyRelu implementation has now passed its focused native target: **25 passed,
zero failed or ignored**, including nine importer/artifact contracts and sixteen actual
scalar/optimized executor tests. An empty required ONNX input is refused by the existing
wire parser as `Limit`; the reconstructed test expectation was corrected without changing
production parser or numerical behavior. This does not qualify the broader runtime.

## Native recording queries, independent retention cleanup, and LeakyRelu (2026-11-07)

Three functional slices advance the footage and model work without closing their broader
qualification beads:

- **Native archive metadata through AOP-005:** `fss query --target recordings` and MCP
  `query` with `target=recordings` read one exactly pinned AVC/HEVC catalog. They return H0
  metadata handles, half-open decode-clock overlaps, indexed gaps and declared whole-window
  hydration byte quotes. A sealed publication reader verifies metadata, exact member slots
  and the flat reference closure's local tombstones with one nonrefillable allowance and
  final revalidation. Current protected deployment context is independently bracketed.
  The MCP operator must bind an archive root at launch; clients cannot override paths or
  principal. Source availability, live/physical coverage, absence and UTC remain unknown.
  See [native recording query usage](docs/AGENT_NATIVE_RECORDING_QUERY.md).
- **Retention progress around holds:** deterministic candidate-union selection can remove
  independent expired imports while retaining explicit `closure_blocked` candidates.
  Shared-source/derivative holds and open effects are checked on each proposed union and
  the final complete selection. Unblocked requests preserve v1 bytes; witnessed exclusions
  use the registered retention-selection v2 inside existing deletion v3 envelopes. Fresh
  approval recomputes all decisions, while durable retries keep the original retained plan.
  See [retention cleanup](docs/retention_cleanup.md).
- **Bounded ONNX LeakyRelu:** the opset-13 importer admits finite F32 activations with a
  finite slope in [0,1], including default 0.01, using the existing frozen native operators.
  Original-first strict pooling preserves signed-zero/subnormal ties; alpha one takes an
  identity path. Helper storage, nodes, constants and work remain bounded, and exported
  artifacts bind the implementation source. Other slopes refuse. See
  [ONNX import](docs/onnx_import.md).

**Original checkpoint validation was incomplete; the model result is updated above.** The initial native baseline check was killed compiling unchanged
Asupersync 0.5.0. A lower-memory native check and model test reruns were then interrupted when
the execution environment became unavailable. Initial model-test module-path/reexport errors
were corrected, but the final rerun did not complete. No Rust test pass, final format pass,
full repository qualification, live-camera result or release approval is claimed.

The prepared changes were recovered into GitHub objects and committed directly to main with
exact expected-head checks. Recovery bytes and SHA-256 manifest rows were fetched back and
verified. Independent source review checked the new recording/publication/CLI APIs and
retention closure/revalidation/retry paths. MCP discovery JSON parsed within the adapter's
existing frame/node/depth bounds. These static checks do not replace execution.

Authored contracts cover publication metadata custody and final races, both codecs,
source leaves absent/corrupt, exact scopes, gaps, quotas, cancellation, protected context,
fixed MCP bindings, independent/shared holds, union-only effect blockers, stale approvals,
all deletion cut points and cold retry, and bitwise model/artifact execution over finite
F32 boundary cases. The focused targets and pending gates are retained in
[the session handoff](docs/SESSION_HANDOFF_2026-11-07_RECORDING_RETENTION.json).
VIT-008, VIT-015, VIT-006 and broader model qualification remain open.


## Bounded AVC recorder replay capture and durable receipt (2026-11-06; targeted native validation passed)

Direct single AVC capture accepts an explicitly supplied recorder replay URI and
`--replay-start`/`--replay-end` compact UTC endpoints. Pure preview and exact
approval bind the route, request, fixed timing and finite native resource limits.
The request derives a distinct archive decode clock and namespace while
preserving the original authority anchor and packet receive clock. Live plans
remain unchanged when replay is absent; unsupported wrapper/codec/recovery modes
refuse before effects.

Replay SETUP/PLAY require the ONVIF replay option and an unpaced, closed forward
clock range of at most seven days. Before Playing, the recorder must acknowledge
one contained range. Digest retries preserve intent while reporting the successful
CSeq. Contradictory echoes, widened/malformed responses and typed 456/457/551
refusals never trigger live fallback or broader authority.

A root-last receipt retains requested and accepted ranges, successful PLAY CSeq,
approval, original authority/scope, exact durable window/leaf closure, termination
and separate publication completeness. At most 64 windows/64 KiB are admitted.
Each slot must belong to the exact replay namespace. Publication and cold loading
repeat native original-source verification plus slot/tombstone checks. Failed
attempts can retain receipts over their durable prefixes without changing their
capture error. No requested-interval completion, historical frame timestamp,
upstream retention inventory or device qualification is inferred.

`fss-archive inspect-replay` exposes pinned cold retrieval as an operator command.
It requires the existing archive and independent request/root/scope identities,
re-verifies every original, then emits at most 64 KiB of metadata. Missing or
altered pins, locked/incomplete storage, budget exhaustion and tombstoned originals
refuse without a success report. Supervised capture receipts retain the exact
outer approval, including their watchdog policy.

**Native validation:** 350 tests passed with zero failures or ignored cases:
15 replay protocol contracts, 15 durable receipt contracts, all six replay
capture loopbacks, all 302 capture-binary unit tests, eight replay-inspector
process contracts and four existing archive operator process contracts. The
loopback selection filters 100 unrelated integration cases. Pinned nightly
`2026-08-31` compiled the unchanged locked production dependencies with serialized
compiler stages and 256 Asupersync codegen units; no source, dependency, assertion
or qualification gate was weakened. The tested worktree starts at `aabf93d` with
the six final feature files matching `9ae9a98`; unrelated concurrent upstream
changes and complete repository release qualification are outside these runs.
Counts, source pins, compiler settings and log hashes are retained in
`docs/RTSP_REPLAY_NATIVE_RESULTS.json`.
See `docs/RTSP_RECORDER_REPLAY.md`. This advances
`fss-vit022-recorder-retrieval-5js5o`; discovery, frame-time indexing,
retention inventory and general recorder qualification keep the broad bead open.

## Static ONNX Pad and crop execution (2026-11-06)

The opset-13 importer admits constant-mode Pad for static F32 tensors of rank
one through four. Positive values add exact constant borders on any axis;
negative values crop those axes. An optional finite scalar fill preserves its
bits, including negative zero and subnormals; omission selects positive zero.
Cropping precedes expansion, followed by at most one Concat per padded axis.
No-op padding uses Reshape. Existing native operators, original ONNX custody,
shared resource limits and cancellation remain in force. Empty retained axes,
dynamic controls, reflect/edge mode and unsupported ranks refuse explicitly.

**Native validation:** the dedicated `onnx_pad_execution` target passed all 12
tests (10 authored integration tests and two included production executor tests)
with pinned nightly `2026-08-31` and the unchanged locked dependency set. Literal
mixed-sign cases and an independent coordinate oracle check ranks 1–4, exact
bits, canonical artifact export/reload, Pad-to-Conv execution, control/data dual
use, helper-name collisions, malformed controls, budgets and cancellation.
The recovered complete post-Pad Model IR package run passed all 290 tests with
zero failures or ignored tests, including the 20 production library tests. Its
tested Pad/importer/Resize sources match the published blobs. This advances
`fss-x4a.14.10`; general ONNX coverage and deployment qualification remain open.

## Fractional and shrinking ONNX Resize (2026-11-06; native integration verified)

The bounded opset-13 importer now lowers static nearest-neighbor fractional
scales, downsampling, explicit size ratios, and mixed shrinking/enlarging spatial
axes for NCHW tensors. It preserves batch/channel dimensions and supports the
existing `asymmetric/floor` and `half_pixel/round_prefer_floor` profiles. Exact
F32 source-scale ratios determine output extents and coordinate selection;
explicit sizes use the exact output/input ratio. Checked arithmetic preserves
rounding ties and boundary clamping.

Noninteger axes become bounded positive-stride Slice runs and Concat operations.
A 480-by-640 to 240-by-320 resize needs two Slice nodes. Shrinking executes before
enlarging another axis to avoid an unnecessarily large intermediate. Previously
admitted integer models retain the original four-node lowering and canonical
graph. Spatial factors remain at most 64, noninteger axes admit at most 4096
output coordinates, and existing tensor/node/work/cancellation limits apply.
No native operator, schema or production dependency was added. Both new/lowered
source files participate in importer identity; original ONNX custody is unchanged.
See `docs/onnx_import.md`.

**Development validation:** all six standalone tests of the unchanged production
coordinate planner passed under pinned nightly `2026-08-31`. These exhaust input
lengths 1–24 and output lengths 1–64 under both profiles, check 21 F32 scale cases
over input lengths 1–32, literal ties and adjacent values, actual run expansion,
resource extrema and every planning cancellation checkpoint. Full artifact
integration tests cover canonical export/reload, production scalar execution,
bit preservation, detector-style graphs, legacy bytes, quotas and cancellation,
and have now executed successfully after the build environment was restored.
The dedicated target passed all 17 tests. Its scale-rounding fixture needed an
explicit F32 input literal; no production Resize correction was required.

**Published recovery scope:** the executor became unavailable before publication.
Production source and tests were recovered through GitHub from recorded edits
and complete source-review snapshots. The module and importer-identity changes
match their recorded final Git blob prefixes; the integer lowering is identical
to the baseline. The recovered production files and corrected fixture were
natively recompiled against real locked dependencies. Before adding Pad, the
complete `fss-model-ir` package passed 278 tests with zero failures or ignored
tests. These are native package and artifact-integration results, not complete
repository/runtime qualification. This advances `fss-x4a.14.10`; the broad bead
remains open.

## Inherited byte offsets in multiplexed fragmented MP4 (2026-11-06; recovery verified)

Native AVC/HEVC import now resolves selected video fragments whose byte base
depends on preceding track fragments. It traces only the required dependency
chain, validates each predecessor's own defaults and self-contained sample
reference, and inherits the final run cursor with checked signed offsets.
Selected video retains original ranges, media ticks and Annex-B mappings.
Independent bases stop dependency tracing; every movie fragment starts a fresh
addressing context. Supporting entries share the existing table allowance and
cancellation owner. All consumed sample ranges must fit complete media boxes
and must not overlap. Empty-duration fragments, required empty predecessors,
and contradictory first/per-sample flags refuse explicitly. See
`docs/IMPLICIT_MP4_FRAGMENT_OFFSETS.md` for the supported profile.

**Development validation:** before the executor became unavailable, the original
working copy passed 87 native tests: 13 new inherited-offset contracts, all
48 container unit tests and 26 existing AVC/HEVC regression tests. The three
malformed-media gauntlets exercised 58,000 mutants. Tests used pinned nightly
`2026-08-31`, the complete production packet/container libraries and their real
standard-library dependency closure, without source or feature substitutions.
Both retained AVC/HEVC recordings preserved all ten video samples, media ticks
and Annex-B bytes. The original new target checked exact shared budgets, every
parser cancellation checkpoint and every truncated prefix. Independent source
review, selected formatting, whitespace and the eight-path staged manifest gate
passed before the outage.

**Published recovery scope:** the executor went offline before the staged change
could be committed. Production files were recovered from recorded diffs and
re-reviewed through GitHub. The original 13-contract source was not fully
recoverable; the published target retains five complete original contracts for
source preservation, default precedence, continued/backward-positioned runs,
multi-fragment dependency chains, and signed explicit offsets. The recovered
tree has now been natively rebuilt with pinned nightly `2026-08-31` and the
unchanged locked dependency set. The complete container package passed 133
tests, with one existing ignored test; the complete packet package passed 329,
with two existing ignored tests. These results cover the five published
contracts and the current upstream AAC additions. They do not recover the
other eight original test sources or claim complete repository, codec,
retained-store/file-adapter or production qualification.
This advances `fss-x4a.12.14` and `fss-x4a.12.2`; both broad beads remain open.

## Retained movie-time footage selection (2026-11-06)

`fss-file select-movie` now maps a half-open MP4/MOV movie-time interval to
original retained video segments and the separate coding-order ranges needed for
Annex-B extraction. The pure planner applies unit-rate edits and signed
composition offsets with exact rational boundaries, preserves repeated
presentation occurrences, and distinguishes empty edits from unrepresented time.
It quotes all required random-access preroll and intervening coding samples,
source bytes and Annex-B bootstrap bytes under independent work/output limits.
Continuous decode runs must have an exact, nonoverlapping presentation-duration
grid; ambiguous timing and `cslg` shift profiles refuse instead of being guessed.
Random-access bootstrap never crosses a decode-time discontinuity.

The retained bridge authenticates the completed import root, manifest, ordered
source chunks, whole original digest and every retained sample range/digest.
It reparses the same admitted indexed, fragmented, mixed, in-band and recoverable-tail
source profile, then revalidates custody before releasing the byte-free result.
Source reading has its own ceiling, independent of the selected decode bytes.
Cancellation applies to selection and streamed report delivery; a partial report
cannot claim completion. The command uses existing operator startup/recovery.
It does not replace the sealed canonical metadata reader, export media, decode
pixels, establish UTC or certify coverage/absence. Native reconstructed origins
remain outside this original `ADP-FILE-001` import contract.

**Verification scope:** the complete combined `fss-container` suite passes 125
native tests, followed by one additional passing mixed-layout selector contract.
The 16 pure timeline contracts cover edit/PTS mapping, exact costs, gaps, limits
and cancellation. The added AVC/HEVC regression verifies original sample indices
and bytes across indexed/fragment joins, different edit mappings, exact Annex-B
quotes, and a forward gap that cannot borrow the preceding bootstrap.

The targeted production `cargo check` passes under pinned nightly
`2026-08-31`, locked/offline dependencies, one build job, debug/incremental
compilation disabled and `-Zthreads=1 -Zmir-opt-level=0`. It typechecks the
retained bridge, the nine-test retained integration target, and production
`fss-file`. The actual retained test build was then attempted with the same
settings: code generation for unchanged `asupersync v0.5.0` ended with
`signal: 9, SIGKILL` before any test executable started. The log does not
establish the signal sender/cause; shared-memory pressure is not asserted as a
proven cause. The nine retained contracts therefore remain **unexecuted**.
Six CLI/parser contracts and four private retained-unit contracts are authored,
formatted and reviewed but have not been natively typechecked or executed;
production `cargo check --bin` does not compile its `cfg(test)` modules.
No dependency, feature set or qualification gate was removed to obtain a pass.
The scoped codec and container tests do not qualify the complete asynchronous
reference/CLI dependency closure or the repository. See
`docs/RETAINED_MOVIE_SELECTION.md` for usage, bounds and current timing admission.
This advances `fss-vit-je36t.8` and `fss-x4a.13.8`; the broad footage query,
incident retrieval and review/export beads remain open.

## Native High-profile H.264 CAVLC level escapes (2026-11-06)

The decoder now admits bounded extended CAVLC residual-level escape prefixes for
8-bit High-profile streams and routes that admission from the active SPS.
Baseline, Main and Extended retain their prefix ceiling. Contradictory legacy
constraint flags on the High profile, oversized prefixes and truncated escapes
refuse; recovery requires a subsequent valid random-access picture. Production
decoding stays in the existing first-party Rust implementation.

**Verification scope:** all 176 native `fss-codec-h264` tests pass under pinned
nightly `2026-08-31`, locked/offline dependencies, serial compilation and the
default test profile. This includes 88 unit, 43 decode-conformance, 21 hostile-input,
two malformed-media gauntlet and 22 access-unit/POC/real-stream tests, with no
failures or ignored cases. The new frozen High CAVLC fixture matches all decoded
pixels of its independent, pinned FFmpeg oracle; boundary, sign, suffix adaptation,
active-profile, refusal and recovery tests pass. Formatting and scoped integrity
checks pass. This advances `fss-x4a.12.23`; full profile/device qualification
and the repository release gate remain open.

## Mixed MP4 recordings and compact sample-size tables (2026-11-06)

The native AVC/HEVC MP4 reader now admits an initial indexed movie followed by
fragments. Both layouts share one sample selection, source-range overlap check,
and resource allowance. Fragment decode time continues from the indexed decode
end; explicit forward gaps remain visible and reversing timestamps refuse. Tail
recovery can retain a complete indexed prefix before a torn first fragment, with
the discarded suffix explicit and unvalidated. Initial sample bytes must be complete.

The same reader now accepts `stz2` 4-, 8-, and 16-bit sample sizes as an exclusive
alternative to `stsz`. Exact lengths, counts, reserved bits, nibble padding, nonzero
sample sizes, shared quotas, and cancellation are checked before publication.
Both features feed the existing `mp4avc` / `mp4hevc` file-adapter entrypoints;
no decoder, runtime dependency, import format, or custody encoding was added.

**Verification scope:** the complete `fss-container` suite passes 109 native tests
under pinned nightly `2026-08-31`, locked/offline dependencies, serial compilation,
zero debug information, and disabled incremental compilation. This includes 11
mixed-recording contracts and seven compact-table contracts. Tests preserve exact
source bytes, media ticks, Annex-B mappings, independent AVC/HEVC decoded frame
hashes, random-access behavior, every-byte truncated prefixes, quotas, and every
parser cancellation checkpoint. Both frozen recordings also independently decode
to all ten existing FFmpeg frame-hash oracles. Source review, selected formatting,
whitespace, and staged-file integrity checks pass.

The existing indexed-duration admission rule remains: a known `mdhd.duration`
must match the indexed decode deltas. The raw FFmpeg 6.1.1 open-GOP HEVC remux
used during development falls outside this profile and remains a refusal case.
The positive laboratory fixture changes only that declared duration; its raw and
adjusted digests and exact transformation are documented. Production never applies
that adjustment. See `docs/MIXED_MP4_RECORDINGS.md` and
`docs/COMPACT_MP4_SAMPLE_SIZES.md`. These results do not qualify the complete file
import/retained-store runtime, physical cameras, capture UTC, or production use.
This advances `fss-x4a.12.14` and `fss-x4a.12.2`; both broad beads remain open.

## Static automatic padding for native ONNX import (2026-11-06)

The bounded opset-13 importer now lowers `VALID`, `SAME_UPPER`, and `SAME_LOWER`
for `Conv`, `MaxPool`, and `AveragePool` into the existing explicit native padding.
Static input dimensions, strides, and convolution dilation determine checked pads;
odd padding goes to the end for UPPER and the beginning for LOWER. Conflicting
explicit pads, malformed attributes, overflow, and output-shape disagreement refuse.
Absent/`NOTSET` graphs retain their existing canonical graph and parameter semantics;
artifact metadata continues to bind the exact original source.
The importer identity includes the new source; no native operator, schema, or
production dependency changes. See `docs/onnx_import.md`.

**Verification scope:** the complete `fss-model-ir` suite passes 264 native tests
under pinned nightly `2026-08-31` with locked/offline dependencies, serial
compilation, zero debug information, and incremental compilation disabled. This
includes the 59 initially targeted tests: 20 Model IR unit tests, 16 detector-block,
11 automatic-padding, and 12 existing pooling tests. The new
target includes nine padding contracts plus two unchanged scalar-executor smoke
contracts; it checks 207 pooling and 90 grouped/dilated convolution combinations
against independent coordinate oracles, production scalar execution,
graph/Safetensors reload, exact source retention, budgets, and cancellation.
Independent source review, selected Rust formatting, whitespace, and staged-file
integrity checks pass. This target imports the unchanged production scalar
executor and weight parser; it does not qualify the full asynchronous reference
runtime, package CLI, model accuracy, or a detector deployment. This advances
`fss-x4a.14.10`; the broad bead remains open.

## Canonical retained-footage metadata query (2026-11-06, native execution pending)

`fss query --target footage` and the MCP `query` tool now select completed
`ADP-FILE-001` import/capsule metadata by exact sensor, stream and inclusive recorded
capture-interval overlap. Existing queries still default to events. The canonical
query/case envelope retains exact source handles, native query/read receipts,
protected deployment knowledge, a complete-index selection witness and bounded
continuations. Footage-specific privacy domains are explicit; raw media remains
redacted and its current availability stays unknown.

The native reader verifies canonical import and capsule metadata, source ranges,
flat and partitioned publication custody, current deletion restrictions and local
tombstones. One shared metadata allowance covers initial history, index reads and
final custody/head revalidation. It neither opens the writable deployment nor runs
normal recovery or a global media scan. A separate `doctor_inspected` marker keeps
ordinary doctor/context output unchanged and identifies the metadata-only read's
uninspected storage health. Failed/corrupt/over-budget reads cannot become empty
successes. Metadata context also skips optional untyped model-receipt hydration: a
bare digest may alias media, so analysis-dependent absence stays uncertified. See `docs/AGENT_FOOTAGE_QUERY.md` for usage and exact boundaries.

**Verification scope:** selected Rust formatting/syntax and whitespace checks pass.
Twelve native engine/context contracts, four CLI grammar contracts, MCP dispatch/discovery
contracts and a real-process three-page import/CLI/MCP parity contract are authored.
They have **not been executed**: both full production checks, including a serial
`-Zthreads=1 -Zmir-opt-level=0` retry with debug information and incremental
compilation disabled, were killed while compiling unchanged `asupersync 0.5.0`,
before any FSS diagnostics. No dependency source, feature set or required target was
removed to obtain a pass. Three targeted Python registry tests pass; the two broader
constitution/drift checks retain the same 51 pre-existing error signatures, with
no additional errors from the seven new domains.

This advances `fss-vit-je36t.15` and the agent-access portion of
`fss-vit-je36t.8`; both remain open. Live archive UTC queries and retained QSR still
have separate owners with normal startup semantics. This slice does not claim
always-on recording, live camera qualification, POS-linked metrics, trusted UTC,
physical coverage or absence, repository qualification, or production readiness.

## Acquisition admission authority and lifecycle time (2026-11-06)

Live acquisition now enforces the receipt credential method and adapter buffer ceiling at
admission, matching the independent checkpoint verifier. Adapter acceptance, first-frame
admission and every new continuity window revalidate the receipt's identity, capabilities and
inclusive expiry interval. New coverage through reconciliation uses the same gate. Expired
receipts still permit loss, uncertainty, failure and quiescence records; restoring exact
historical evidence never renews acquisition authority or removes the sticky absence barrier.

Lifecycle times cannot be negative or precede the request or last retained transition.
Checkpoint encoding rejects a reversing audit tail, and recovery refuses a time earlier than
retained history. These lifecycle times remain distinct from media presentation timestamps;
the existing canonical witness/checkpoint formats are unchanged. All refusals precede state
and audit mutation. See `docs/ACQUISITION_CONTINUITY_RECOVERY.md` for the contract and limits.

**Verification scope:** 254 targeted native tests pass under pinned nightly `2026-08-31`
with locked/offline dependencies: 193 core unit tests, 32 acquisition lifecycle contracts,
14 reconnect guards and 15 recovery contracts. Independent source review, formatting and
changed-file integrity checks also pass. These are scoped developer results, not a completed
repository qualification or production approval.

## Retained capture clock index and UTC footage candidates (2026-11-05, native execution pending)

Clock-enabled bounded AVC/HEVC capture now carries a measured same-session node
clock through durable original recording windows and into `fss-archive query-utc`.
`--clock-ntp-peer` is an explicit approval extension with its own endpoint grant,
97-byte network ceiling, finite sampling/table/index budgets and a 60-second
capture limit. Each reconnect attempt obtains an independent exchange on its own
`TaskClock`; the earlier site probe's monotonic origin is never reused.

The pure retained index binds raw synchronization evidence, completed native read
brackets, terminal sample, exact source/generation/receive clock, and every packet
admission from each original window. Reordered packets and source-only lookahead
contribute their actual extrema. The final root-last companion includes original
window roots and their complete four-child closure without changing recording or
catalog bytes. Sample failure refuses annotation; already durable footage remains
accounted for. Indeterminate companion publication blocks automatic continuation.

UTC lookup pins both the recovered archive snapshot and clock-index root, replays
actual retained source, recomputes the intervals, and returns whole-window candidate
handles with hydration costs. Extra originals remain explicit `clock_unavailable`
rows, charged to the same atomic output limits. No camera exposure time, continuous
coverage or absence is inferred. The local daemon remains unauthenticated, with the
fixed 500 ppm drift assumption, finite age and unsupported leap mapping explicit.

**Verification scope:** source formatting/parser checks and changed-file integrity
checks pass. New contracts exercise raw UDP ownership, old proof identities,
retained source/clock binding, corruption/tombstones/cancellation, UTC boundaries,
output budgets, and real-process AVC/HEVC capture followed by cold UTC queries.
These new Rust contracts have **not executed**, and the changed reference/CLI
sources have **not passed native typechecking** in this session. The complete
production dependency check previously died in pinned Asupersync under the shared
8 GiB memory limit and full 63 GiB filesystem; no smaller supported production
configuration or available remote validator was found. No source, dependency,
feature or qualification gate was removed to claim a substitute pass. The earlier
15 packet NTP tests are an executed lower-layer result, not qualification of this
new integration.

The reusable exchange/native sampler is committed at `e4435c0b927f9b02579fcf1415f884c788b43c89`.
This capture-to-query slice advances `fss-vit019-clock-witness-r6d9t` and
`fss-vit-je36t.8`; both remain open. The always-on service in `fss-vit-je36t.5`,
standing acquisition leases, multi-epoch refresh, variable cadence, historical
camera retrieval, and the canonical agent/MCP footage view remain incomplete.
See [the retained node-clock workflow](docs/RETAINED_NODE_CLOCKS.md).

## Native site clock observations (2026-11-05, execution qualification pending)

`fss site probe --clock-ntp-peer <literal-loopback-ip:port>` now has an optional
native clock-evidence producer. Its approval binds one bounded basic NTPv4
exchange, the exact peer and a fixed clock policy. The existing owned runtime
brackets host realtime with its same-session monotonic clock, monitors sampled
clock continuity, and binds the first confirmed picture timestamp to the entire
native processing step that observed it. A clock failure refuses the probe;
remote TEARDOWN and local retirement facts remain explicit on late failures.

The packet layer computes conservative integer offset intervals without assuming
symmetric path delays. The pure correlation refuses stale mappings and permanently
invalidates observed discontinuities. Receipts can retain the exact NTP packets,
host brackets, observation bracket, terminal sample and fixed policy in
`clock_observation`; strict parsing reconstructs and matches `clock_evidence`, and
the canonical receipt digest binds that proof. Default probes and old receipts
without the extension retain their existing approvals and canonical bytes.
Session output labels its optional UTC span as node observation plus RTP duration.
Buffered input, camera exposure and kernel arrival are not silently equated.

**Executed validation:** all 15 native NTP packet contracts pass using the pinned
nightly and complete production core/packet crates. All five changed/new schemas
pass Draft 2020-12 checks and the repository's offline reference checker (40
references, zero errors/warnings). Four existing receipt fixtures, deterministic
clock-proof fixtures and changed property shapes pass 14 positive checks; 13
negative schema controls refuse. Formatting and targeted diff checks pass.
All changed/new artifact hashes are updated in the delta manifest. The full
repository integrity audit still reports 1,391 existing findings on untouched
paths (stale/missing/redundant inventory); this work does not regenerate the base
manifest or conceal that separate qualification failure.

**Unverified execution:** 36 new reference contracts and five new CLI clock
contracts are present but have not run. The normal reference test build was
SIGKILLed in core's dev-only test-support build. A full production binary build
and a lighter full production metadata check both received SIGKILL in the real
pinned Asupersync dependency before the new reference/CLI sources were typechecked.
The shared environment repeatedly hit its 8 GiB memory limit and exhausted its
63 GiB filesystem. No production sources, dependencies, features or qualification
gates were removed or weakened to obtain a substitute pass. These changes are
implemented and reviewed, not native integration-qualified or release-qualified.

This materially advances `fss-vit019-clock-witness-r6d9t`, which remains open.
The source is an unauthenticated local-daemon assertion under an explicit 500 ppm
drift assumption; reconstruction is internal consistency, not trusted UTC,
continuous clock integrity, camera capture-time qualification or clock discipline.
The bounded retained capture mapping above extends this producer. Standing-recorder
start/end/heartbeats, multi-epoch clock refresh and leap/smear policy remain outstanding. See [the operator workflow](docs/SITE_PROBING.md#optional-measured-node-clock-evidence).

## UniFi direct packet reference (2026-11-04, experimental)

`fss-packet::extended_flv` adds bounded, borrowed FLV header/tag views and
heuristic successor-candidate search for an owner-authorized direct-UniFi lab
path. Its `avc` module provides bounded configuration and NAL sample views with
exact tag-relative source spans and signed composition offsets. The exact
source bytes and vendor trailer remain available. A candidate
is not authentication, continuity, stream acquisition, decoding or recording.
`fss-reference::unifi_direct` additionally models part of the controller
handshake and one-track stream-start command as a sans-I/O reference with
explicit local-write outcomes; it does not authenticate the peer or implement
a live controller. The network owner,
source custody, native recording and live-device qualification remain open. See
[`docs/UNIFI_DIRECT_REFERENCE.md`](docs/UNIFI_DIRECT_REFERENCE.md).

The experimental `fss-runtime::tcp_ingress` and UniFi direct ingress compose a
bounded Asupersync TCP source-byte reader with the incremental FLV framer. A
passive G4 capture passed through the combined path over loopback; native UDP
discovery also found that G4 on the owner LAN. Neither test is a direct native
camera-controller session or durable recording. Automatic discovery-command
integration, provisioning and setup remain incomplete.




## QSR final source and proof revalidation (2026-11-05)

`QsrObservationReport::open` now admits its complete canonical result and bounded
JSON before a final native source reconstruction and retained-proof check. This
rechecks source custody, current privacy/deletion, the principal, durable ledger
head and the selected report's exact proof before returning a successful result.
Historical screening consumes the original remaining allowance across both source
passes; it cannot obtain a fresh budget during final verification.

The existing screened-v2 requirement, canonical bytes and JSON format are
preserved. `to_json()` keeps its public signature and returns the already admitted
immutable snapshot of the completed read. Cancellation or an unavailable source
at final delivery returns no successful report.

Two native regressions exercise cancellation after rendering and during the
second actual source pass, cumulative screening work, unchanged source/provenance
bytes, repeatable JSON and an unchanged authority anchor. Complete actual production
reference/CLI/event sources and all affected native test targets have passed
metadata compilation with the real runtime dependencies and no production source
exclusions. Native execution is not yet established by that compilation; the first
full reference code-generation attempt exceeded shared memory before tests ran.
A smaller retry refused to launch when available memory fell below its admission
threshold. The retained occupancy/QSR integration tests remain compiled but
unexecuted in this session. The CLI continues normal exclusive deployment startup/durability recovery, as
qualified in [the QSR workflow](docs/QSR_OBSERVATIONS.md).

## Protected receipt outcome projection and ONVIF workflow contracts (2026-11-04)

The protected probe writer now passes its already observed publication outcome
to a pure renderer. The actual source/destination checks, create-only write,
sync/readback, possible-file-existence updates and runtime outcome classification
remain unchanged. Committed receipts retain their digest/addressability after a
late writer error; unsuccessful writes preserve possible partial-file presence
without reporting a saved receipt or suggesting retry. Private paths, queries,
profile tokens and raw server metadata remain absent from public results.

This was reconciled onto the concurrently published ONVIF command at `1b38ca9`;
its canonical approvals, preview and result interfaces remain intact, including
`binding_basis`, `onvif_http_origin_verified` and `onvif_http_contacted`. Exact
legacy UniFi and published ONVIF JSON parity is tested across six legitimate
publication outcomes with and without credential access. Existing canonical
encoding and preview dispatch are unchanged.

**Executed validation:** 204 repository CLI tests plus four scratch artifact/
compatibility checks pass. These include all 16 published ONVIF tests through the
real protected-file owner, five publication tests, and old-versus-current UniFi
approval/preview parity across eight codec/quality/transport combinations. All
25 actual rendered fixtures pass the published schemas; 34 contradictory
mutations refuse and ten direct/UniFi previews also pass the legacy schema.
The already verified native core remains unchanged (131 executed tests).

Eight new process contracts use the existing actual subprocess/TCP fixture to
cover protected receipt-to-plan flow, Digest, no HTTP endpoint contact, privacy,
independent-pin drift, stale input/destination approvals, file protections,
media/TEARDOWN faults and parent replacement. The complete target compiled and
linked with zero diagnostics, but was **not executed**: the earlier full
Asupersync-backed binary build exceeded the available memory, and the separate
metadata attempt was stopped under sustained pressure. Pure result fixtures do
not claim that publication occurred. No runtime, protocol or successful I/O
substitute was introduced, and no full hardware or release qualification is
claimed.

## Tracker-backed QSR observations from retained evidence (2026-11-04)

`fss-event qsr --root ... --site ... --report-digest ...` now produces a usable
read-only QSR observation report from an exact retained, historically screened
`fss.package_zone_report.v2`. Its sole public constructor cold-reopens the real
source owner, including retained model/detector evidence, native tracker
reconstruction, source custody, current privacy, diagnostic custody and deletion
checks. No second detector or tracker, new media acquisition, QSR retention,
security event or effect is introduced.

The registered QSR vocabulary supplies complete per-zone/source-frame confirmed
model-track counts and presence, the source owner's exact sampled dwell, and
conservative endpoint-separation intervals for adjacent explicitly ordered lane
stages. Roles annotate existing zones and the source report's selected model
class; they do not imply physical people, vehicle identity, a transaction or
customer service. Masked or historically unsupported samples have null counts;
zero observations never certify absence. Missing/tentative/clipped assignments,
source boundaries, excessive gaps, unreliable time, screening exclusions,
ambiguous overlap and skipped/reversed stages interrupt lane sequences explicitly.
Source/model/package/class/tracker/privacy/health roots, frame/capture references,
normalized roles and reducer policy remain bound in the checked canonical result.

**Executed validation:** 15 actual package-zone integration tests passed, including
three new QSR tests over native JPEG and numeric FMPK inference, retained detector
and tracker evidence, retained health diagnostics, screened zones and cold QSR
reconstruction. The fixture correctly excludes its first tentative assignment,
reports six observed samples among seven supported samples and preserves a
498–502 ms sampled dwell. A missing-screening fixture yields seven unknown/null
observations. Corrupt diagnostics, deleted source and changed current privacy
refuse, with no authority-anchor changes. These are deterministic fixture facts,
not detector-accuracy claims for restaurant footage.

Fourteen actual-source reducer/configuration adversaries and three exact CLI
parser tests also pass. The exact new command, verbatim existing deployment
preflight/output helpers and genuine CLI identities executed against real retained
fixtures: clear/unknown results equal the library byte-for-byte, repeated reads
are exact, role-only changes alter identity without custody writes, and ten CLI
refusals pass. Four real JSON projections pass both schema validators; twelve
schema adversaries refuse. The complete unmodified production reference crate
compiled with actual first-party dependencies and checked canonical completion.

The validation scope excludes four unrelated object runtime upload/effect adapter
modules and the outer Asupersync CLI/Cargo qualification, without replacing source,
model, health, privacy, deletion or command implementations. The extended full
multi-binary package-zone regression script was added but not executed end-to-end.
VIT-012 remains open for measured physical queue/detector quality, wait or service
time, door state, cross-camera journeys, native clock witnesses, FLDT rights and
the future fss/1 QSR view. See [the workflow](docs/QSR_OBSERVATIONS.md) and
[registered semantics](registries/QSR_OBSERVATIONS.md).

## Retained sampled occupancy report owner (2026-11-05)

`fss-event package-zones occupancy` and `PackageOccupancyReport::open` add a
source-verified class occupancy projection for VIT-012. It cold-reconstructs an exact retained package-zone report and returns
every source frame and zone, with confirmed actual inside-assignment counts,
canonical anonymous track support and separate tentative, boundary, clipped,
unobserved, masked and health-excluded accounting. A masked or health-excluded
count is unavailable even when no tracks were created. Zero means no usable
positive observation, never physical absence. Existing v1 health remains explicitly
unassessed; v2 retains its exact historical screening policy.

The projection binds source custody, package/model/contract/generation/class,
tracking configuration, privacy, original capture intervals and clock interpretation.
Checked canonical identity covers the complete source report/root and all output
rows. Output is capped at 4 MiB, with no ranked subset or truncation. The actual
retained owner renders first, then revalidates source bytes, privacy, deletion,
principal, ledger head, shared health allowances and retained proof before returning.
The projection creates no new custody, canonical event, absence/coverage certificate,
calibrated population bound or effect authority. The command uses normal exclusive
deployment startup/recovery, which may repair recovery metadata and mark interrupted
committed effects Indeterminate; it does not promise a filesystem-only read.

**Scoped verification:** 13 unchanged production-source reducer/renderer tests pass,
including empty-track privacy/health, tentative/coasting/boundary exclusions, exact
large timestamp strings, canonical support, bounds and cancellation. The schema
validates seven actual-renderer scenarios and rejects five contradictory variants.
Complete actual `fss-reference`, `fss-cli` and
`fss-event` production sources typecheck with the real runtime and Asupersync metadata,
without production exclusions or runtime substitutes. Metadata compilation does
not execute native lifecycle tests. Four new retained JPEG/FMPK source-integration
regressions are present; native test execution and hardware/model-quality qualification
remain separate. Queue length, waiting time, lane stages, continuous coverage and
FLDT consumption remain outside this observation view. The separate `fss-event qsr`
command supplies role annotations, sampled dwell and lane stages only for screened
v2 sources; this diagnostic view preserves v1 compatibility without relaxing QSR
source requirements. See [the workflow](docs/PACKAGE_ZONE_OCCUPANCY.md).


## Protected ONVIF probe-to-plan command workflow (2026-11-04)

`fss site probe --onvif-bindings FILE --receipt-file ABSOLUTE_NEW_FILE` now
connects a protected historical ONVIF handoff to the existing approved native
probe and private receipt writer. Stable Media1 AVC and indefinite Media2
AVC/HEVC are admitted only when exact handoff bytes/file identity, historical
onboarding/profile, explicit codec and independently pinned RTSP scope agree.
The source keeps its original ONVIF HTTP endpoint and complete manifest identity.
The private receipt array can be passed directly to `fss site plan` with matching
bindings, including explicit source selection in a larger unchanged manifest.

Preview checks only the selected protected handoff and absent output destination;
it opens no network or credential lease and writes no output. The approval binds
the original source ordinal, stable profile stream identity, complete bindings,
actual file fingerprint, RTSP route and destination-parent identity. Capabilities
and private control paths remain digest-only in stdout. Mixed binding variants,
session output, JPEG, unsafe private inputs, path overlap, stale handoff/profile
selection and known actual-route inventory conflicts refuse. Handoff ownership
is revalidated at native boundaries and again before the create-only `0600`
writer. Acknowledged TEARDOWN and finalized native work precede publication;
committed output remains explicitly reported after late writer retirement errors.
The result distinguishes ONVIF HTTP contact from RTSP contact and does not claim
authenticated HTTP origin, decoded pixels, retained footage or capture authority.

**Scoped validation:** 104 focused production-source CLI tests pass with compiler
warnings denied, including all 16 new ONVIF protected-owner/command-guard tests,
the actual argument parser, existing handoff/private-file and report contracts,
and byte-identical direct/UniFi approvals and previews against initial main
`738838c` across 48 direct and eight UniFi cases. The reconciled native closure
separately passes 211 tests, including real AVC/HEVC/Digest loopback sessions.
Both affected schemas pass the repository and Draft 2020-12 meta-schema checks.
All 76 instance checks pass: five actual emitted previews, 34 rejected preview
mutations, six constructed result-state fixtures and 31 rejected result mutations.
Result-state fixtures verify the schema contract, not runtime publication.
The broad schema-constitution audit has the same 49 existing findings as the
starting commit; this change adds none. Changed Rust passes pinned formatting.
All changed paths pass the staged integrity-manifest gate; the full worktree
audit still reports unrelated existing catalog drift.

The focused harnesses use actual source owners without protocol or runtime
substitutes. Full CLI subprocesses, outer Asupersync execution/publication
wrappers and hardware remain unverified here: the complete build was stopped
under sustained shared 8 GiB memory pressure before FSS diagnostics. No dependency,
lockfile or qualification gate was weakened. This advances VIT-003's ONVIF
probe-to-plan workflow; automatic HTTP onboarding, all-source scheduling,
continuous recording, TLS and signed-rights verification remain separate work.
See [native site probing](docs/SITE_PROBING.md#probe-an-onvif-source).

## ONVIF probe admission across the original site inventory (2026-11-04)

Native ONVIF probe selection now checks its independently bound RTSP route
against every known direct RTSP/NVR route and UniFi peer in the complete
manifest before connection authority is consulted. Excluding a source from a
single-camera probe cannot hide an equivalent route or conflicting connection
limit on the same physical peer. Canonical route aliases and mapped IPv4
addresses retain the existing inventory rules. Other ONVIF HTTP endpoints do
not imply an RTSP route, and no fake receipt is needed for admission.

This extends the existing protected route owner while preserving its exact
historical onboarding/profile/codec pins. **Scoped validation:** 211 actual-source
native tests pass: 179 unit tests, 25 live probe contracts and seven route
contracts. Three new admission regressions cover duplicate direct/NVR routes,
known UniFi/RTSP peer limits, excluded sources and unknown ONVIF media endpoints.
The existing AVC/HEVC/Digest loopback, preconnection refusal and acknowledged
TEARDOWN contracts remain passing. Pinned formatting and `git diff --check`
pass. These tests do not qualify the full CLI/Asupersync runtime or hardware.

## Native protected ONVIF probe route owner (2026-11-04)

The native site probe can now observe an explicitly bound ONVIF handoff through
its independent RTSP endpoint while keeping the complete original HTTP manifest
and source ordinal. `ProbeRoute::from_onvif` binds the protected handoff digest,
onboarding-plan/profile expectations and advertised AVC/HEVC selection. The live
owner checks those coordinates before network authority and again when emitting
the measured receipt. The generic manifest-only receipt validator stays strict;
only the exact protected route admits the separate RTSP endpoint.

The existing native TCP, Digest, SDP, RTP, picture-syntax and acknowledged
TEARDOWN owners remain responsible for measurement and closure. This slice adds
no ONVIF HTTP contact, network grant, camera-identity or scene-freshness assertion,
clock receipt, decoded pixels or recording. Protected CLI handoff/publication is
a separate integration increment; this core API is additive and preserves the
existing direct and UniFi entry points.

Validation: **128 focused tests passed** with the pinned compiler against the
actual production native dependency closure: 25 live TCP loopback contracts,
7 route contracts, 78 site unit tests and 18 recorded native probe tests. New
cases exercise AVC/HEVC with and without Digest, untouched HTTP listeners,
pre-connect route/codec/generation/authentication drift, media faults and
unacknowledged TEARDOWN. No protocol or success-returning runtime stubs were used.
This is not full Asupersync/workspace, device or release qualification; the
previously documented full-build memory limitation remains.

## Plan explicitly selected site sources (2026-11-04)

`fss site plan` now accepts repeated `--source SOURCE_ID` options. Operators can
plan one successfully probed camera without deleting other cameras from the
manifest and invalidating its receipts. The default still requires the complete
site. Explicit selection preserves the full manifest digest, original source
ordinals and per-camera native plans; its distinct v2 report/approval enumerates
both selected and unselected sources in manifest order.

Selected sources must have exactly matching receipt and protected UniFi/ONVIF binding
inventories. Duplicate, foreign, missing or unselected inputs refuse, and every
selected camera must succeed before any plan is returned. Excluded cameras need
no probes or private exports. Complete manifest validity and credential/output
isolation across every source remain mandatory. The selected protected-input owner checks
scope before private reads and retains the existing file fingerprints, bounded
request authority, exact camera/view/profile/route checks and final revalidation.
Selected actual RTSP routes retain collision and connection-limit checks against
known unselected direct routes and UniFi peers; excluded ONVIF management endpoints
are never invented as RTSP routes. Both input lease sets stay held through mixed
compilation and final revalidation.

**Scoped validation:** all 154 exact-source native planner, compiler and protected
input contracts pass, including 23 native capture-plan tests, against a 124-test
committed ONVIF baseline. Another 70 site/route/geometry contracts pass, including
the new selected actual-route inventory tests. New tests cover selected/native equality,
original indices, explicit-all domain separation, receipt/export scope, excluded
source permissions, whole-manifest validity, file replacement, revocation and
complete refusal. Another 20 exact-source grammar/token/redaction contracts pass,
including the 64-source bound and preservation of ordinary duplicate-option rules.
Legacy direct, JPEG, UniFi, ONVIF AVC and ONVIF HEVC reports and approvals compare
byte-for-byte against upstream commit `3fde67c`; native per-camera behavior is preserved.
The affected schemas pass the repository schema validator;
changed Rust files pass pinned formatting. Full CLI subprocess and native runtime
wrapper tests remain unexecuted here: the full reference build was stopped after
sustained pressure at the environment's 8 GiB ceiling, before FSS diagnostics.
The focused builds use actual production owners and dependencies without protocol
or planning substitutes; they do not qualify the full application or hardware.

This closes the per-source probe-to-plan workflow gap in VIT-001/VIT-002/VIT-004.
The concurrently added ONVIF source planner is preserved. This selection feature
does not add a site executor, continuous recorder, TLS transport or signed rights verification. See [site planning](docs/SITE_PLANNING.md).

## Protected ONVIF site capture compilation (2026-11-04)

`fss site plan --onvif-bindings BINDINGS.json` now compiles stable Media1 AVC
and indefinite Media2 AVC/HEVC handoffs through the existing native `from-onvif`
capture planner. ONVIF, UniFi, direct RTSP/NVR and direct JPEG sources can share
one atomic plan. Exact historical onboarding/profile pins, complete handoff
bytes, actual private-file identity, codec and supplied receipt must agree.
The original manifest retains its ONVIF HTTP endpoint; the binding independently
declares the selected RTSP peer, authority and control subtree. Resolved routes
are checked for duplicates and consistent actual-peer connection ceilings.

Generated commands expose only `--onvif-control-root-digest` for the private
subtree. The native reader resolves that digest to one exact admissible ancestor
of the protected presentation path, without fallback or URI normalization.
Private presentation/query/control values remain absent from argv and previews.
Original standalone explicit-root approvals retain their encoding. Sensor
identity stays stable across profile changes; stream and operation identities
also bind the selected profile. Actual handoff/export leases remain held and
revalidated through complete mixed-site planning, with no network, secret or
write capability enabled.

**Scoped validation:** 125 focused native planner/private-file tests pass in
parallel, including an exact-source export/compatibility check, plus three new
original-manifest/route-admission contracts. Actual direct-only and UniFi-only
reports are byte-identical to the baseline. Fourteen emitted plan/binding
instances validate against the schemas; 28 negative schema cases and two existing
UniFi policy/redaction contracts pass. The complete CLI process-test target,
including two ONVIF subprocess regressions, compiles and links with zero warnings
against the genuine scoped libraries; those subprocesses have not been executed.
The focused build excludes the outer Asupersync request wrappers and live
execution. Full CLI/runtime compilation remains unverified at the environment's
8 GiB Asupersync build ceiling. The full reference test build was SIGKILLed;
a serialized metadata-only CLI check was stopped under the same sustained memory
pressure before FSS diagnostics. No dependency, lockfile or gate was weakened.

This advances VIT-002's source-to-capture workflow. The report explicitly states
`operator-bound-historical-consistency` and `onvif_http_origin_verified: false`:
the handoff does not authenticate its HTTP origin or prove current liveness.
Native ONVIF site receipt production, automatic all-source probing, signed-rights
verification, synchronized native clock witnesses and continuous site execution
remain separate work. See [site bindings](docs/SITE_PLANNING.md#onvif-site-bindings)
and [native onboarding](docs/ONVIF_ONBOARDING.md).

## Lease renewal preserves controller ownership (2026-11-04)

`LeaseRegistry::renew` now extends a finite deadline monotonically. Shorter
requests, exact retries and delayed retries cannot erase an already-granted
extension or make a competing controller eligible early. Renewal retains the
same lease identity and fence, updates both registry indexes, and cannot revive
an expiry already observed. Existing unbounded leases can still receive their
first finite deadline.

Acquisition and renewal reject unrepresentable `now + ttl_ns` through the typed
`LeaseError::ExpiryOverflow`. Arithmetic is checked before any lifecycle mutation,
so a refused request cannot consume a fence, create a resource, shorten a deadline
or partially expire the previous holder. Time remains explicitly caller-supplied;
this adds no ambient clock or new effect authority.

**Scoped validation:** all 20 focused lease contracts pass on the pinned nightly,
using the production lease module and complete actual `fss-core`. Eleven
regressions fail against the previous implementation. Coverage includes competing
controllers, both indexes, terminal states, delayed retries, signed timestamp and
duration extremes, and exact representable expiry boundaries. The existing
unbounded-to-finite behavior used by effect-authority tests is preserved. This
focused test is not full runtime/effect integration or release qualification.

## Exact zone membership and sampling-gap dwell limits (2026-11-04)

Site zones now use exact integer cross products for strict-interior membership.
Fractional edge intersections no longer change membership when vertices are
reversed or rotated. Every edge and vertex is excluded consistently; malformed,
self-intersecting or out-of-bounds polygons are refused by the shared validator.

`SiteZone::dwell_intervals_with_max_gap` adds an explicit maximum sampling gap.
An interruption longer than that limit separates visits, while an outside or
boundary sample always ends the current span. The existing reducer retains its
unrestricted-gap behavior. Both validate the complete input before reducing,
validate the polygon once per sequence, and enforce the one-million-sample bound.
These intervals describe supplied samples; they do not prove continuous presence
or coverage during unobserved time.

**Scoped validation:** 52 exact-source site and zone contracts pass on the pinned
nightly with the complete actual `fss-core` and production URI, parser and encoding
modules. New coverage includes independent shape oracles under every winding and
starting vertex, coordinate and polygon limits, malformed input tails, exact gap
boundaries, and the maximum sample/output count. Two additional clock regressions
preserve full elapsed time across repeated RTP wraps and verify that uncertainty
only widens the already-corrected UTC anchor. Live probe modules are excluded from
this focused build; it does not qualify the full CLI or runtime.

This advances the geometric/temporal primitive of VIT-012. Observation vocabulary,
track/model/policy provenance, eligibility and coverage witnesses, and integration
into QSR queries remain open.

## Alert dispatch timing before commitment (2026-11-04)

The shared reference alert-dispatch path now requires strict preparation,
commitment and outcome ordering while an operation is still `Prepared`. Invalid
timestamps refuse before authority revalidation can cancel the operation, before
journal commitment and before provider dispatch. The in-memory, durable and
deployment callers share this check. This prevents a delivered notification from
being stranded at `Committed` solely because its supplied outcome time cannot
be recorded. Existing reconciliation requirements and terminal retry behavior
remain unchanged, including at the signed timestamp limits.

**Scoped validation:** all four new regression bodies pass against the actual
alert/provider and durable-journal implementations, including unchanged durable
bytes on refusal, cold reopen, corrected retry and idempotent reconciliation.
Replacing only the dispatch function with its previous body makes the three
defect regressions fail; the valid numeric-boundary compatibility test still
passes. The focused harness uses genuine core, ledger, object and publication
code with an explicit reference-event fixture. It excludes native webhook and
the unreachable native source-health branch, which traps if reached. This is
dispatch/recovery validation, not full runtime, source-health or webhook
qualification. The complete Cargo build remains blocked in Asupersync as
described below; no dependency or qualification gate was changed.

## Conservative site clock-window admission (2026-11-04)

`SiteProbeReceipt::utc_window()` now validates directly constructed receipts before
performing timestamp arithmetic. Invalid frame counts, clock rates, cadence,
witnesses and inconsistent RTP endpoints return `None` without panicking. Fractional
nanosecond durations round outward, and an unrepresentable upper uncertainty bound
refuses instead of saturating into a narrower interval. Existing integral-duration
windows and canonical receipt bytes are unchanged.

**Scoped validation:** 38 exact-source site and zone-dwell contracts pass with the
pinned nightly, the complete actual `fss-core` crate, and the production URI,
parser and canonical encoding code. All three new regressions fail against the
previous `utc_window()` body, reproducing the panic, inward rounding and saturated
uncertainty. The probe-receipt schema also passes its repository validator. The
focused build excludes live probe modules; it is not a full CLI/runtime test.
The serialized full reference build, with debug information disabled, was again
SIGKILLed inside Asupersync before FSS diagnostics at this environment's 8 GiB
ceiling. No manifest, lockfile or qualification gate was weakened.

This advances the mapping boundary of VIT-019. Native clock sampling, clock-step
detection and recorder heartbeat witnesses remain separate work; no native clock
producer or live UTC capture-time qualification is claimed.

## Local camera onboarding: protected live UniFi receipts and ONVIF Digest offers

The native probe owner now accepts an exact UniFi selection while preserving the
original site manifest, source generation and camera/view identity. It validates
camera ID, authority, literal peer and explicitly selected plaintext endpoint
before the first network admission. Existing direct RTSP/NVR constructors and
observation contracts remain available. Token-bearing resources retain their
exact path/query spelling; there is no source-kind rewrite or guessed receipt.

The CLI adds `site probe --unifi-bindings BINDINGS.json --receipt-file FILE` for
AVC/HEVC. It uses the same protected export bindings as site planning. Preview
binds export content and actual file identity, original manifest, quality/view,
route and the new private destination's parent identity. The live owner keeps
revalidating the export. A matching acknowledged TEARDOWN and finalized native
request precede the separate create-only `0600` receipt publication. The ordinary
receipt array feeds `site plan --probes` with the same manifest and bindings.
Stdout contains safe selection/file/receipt digests; capability URLs remain in
private files. UniFi session output is refused. Partial write and durable receipt
with late writer failure have distinct reported outcomes and never auto-retry.

ONVIF HTTP parsing and all Digest exchange owners now accept repeated fields and
combined authentication offers, including Basic beside Digest and several Digest
algorithms. They share RTSP's bounded strongest-permitted selector, preserving
pinned realm, exact signed target, explicit legacy policy and one retry. Basic,
malformed or ambiguous challenges cannot acquire credentials.

**Scoped validation:** exact production modules passed 53 HTTP, native ONVIF
onboarding and RTSP Digest tests, plus 79 site/observer/native-loopback probe
contracts and 10 protected-file contracts, including destination identity across
separately owned requests. The focused harnesses include the production source
directories and actual first-party dependencies, with no protocol stubs or
repository manifest changes. The complete CLI process-test fixture, including
seven new UniFi tests, compiles against those actual protocol modules and the
actual JSON renderer; its subprocesses remain unexecuted. Both schemas pass the
repository schema validator.

**Build limit:** full workspace test compilation and even metadata-only
`cargo check` were SIGKILLed inside `asupersync` at the environment's 8 GiB memory
ceiling before FSS source diagnostics. CLI/runtime and PullPoint compilation and
execution therefore remain unverified by a full production build. The isolated
checks above do not substitute for that build or claim hardware, continuous
recording, authenticated freshness or release qualification.

The hosted dashboard workflow for reference commit `58a45a0` also stopped in the
repository-owned qualification lane before compilation, on existing dependency
constitution/allowlist and schema-registration failures. No dependency manifest,
lockfile, approval rule or qualification gate was changed for this work.

This closes the private live-receipt handoff gap for UniFi sources in the existing
site planning workflow. Automatic Protect export acquisition, TLS/RTSPS, ONVIF
site-source resolution, all-source probing, signed rights verification and a site
executor remain separate work. See [live probing](docs/SITE_PROBING.md) and
[ONVIF onboarding](docs/ONVIF_ONBOARDING.md).

## Protected UniFi site capture compilation

`fss site plan --unifi-bindings BINDINGS.json` now compiles UniFi Protect
AVC/HEVC sources into the existing `from-unifi` single-session capture command,
alongside direct RTSP/NVR and JPEG sources. The strict v1 binding document pins
the canonical site manifest and each private export's complete bytes, exact
quality and transport. The native private-file owner checks actual filesystem
identity, permissions, link count and content before and after compilation.
Every source must succeed before a plan is released.

The compiler verifies the exported camera ID and selected main/package view,
manifest peer/authority, exact receipt route and the complete native capture
plan. It rejects missing/disabled qualities, secure-only endpoints, mismatched
cameras or receipts, output/credential overlap and duplicate resolved routes.
It does not rewrite URLs, choose a fallback or infer codec/cadence from a model.
Main and package views receive separate sensor/stream and operation identities.
The generated arguments and nested native previews omit selected capability
URLs; the native outer approval binds the actual protected-file fingerprint.
An identical-content replacement file therefore requires a fresh approval.

The standalone `from-unifi` binary and site compiler now share one pure selection,
approval and report owner. Existing single and reconnect approval/report bytes
are preserved. Direct-only site approvals and complete reports remain identical
to the prior implementation. The protected adapter has a five-second request,
16,384 metadata-operation allowance, 256 KiB per-export and 8 MiB aggregate
input ceilings, and a 32 MiB declared logical working reservation, not measured
RSS. It uses the existing runtime without network, write or credential grants.

**Validation:** the exact complete native planner dependency closure passes
59 test executions: 23 existing native capture contracts, nine new UniFi site
compiler contracts, nine shared UniFi helper contracts, and 18 private-file
contract executions from two inclusion sites. Another 18 protected-input tests
pass, including actual file boundaries and the complete compiler; five exact
CLI grammar checks pass. Six permanent schema contracts pass, all six actual
emitted plans validate, and 28 malformed plan variants refuse. Side-by-side
compilation of the prior and current site compiler proves byte-identical direct
AVC/HEVC and mixed JPEG outputs and approvals. The actual site command-test
source, including two new UniFi process contracts, compiles.

The focused builds use actual production owners, native planners and real file
fingerprints. They omit unrelated dependency modules and do not substitute a
runtime or capture implementation. The full Asupersync-backed CLI processes and
the protected adapter's final runtime wrapper remain unexecuted because the
serialized full build was SIGKILLed in Asupersync before FSS diagnostics. Native
hardware and release qualification remain unclaimed.

This advances the site compiler portion of VIT-004. The subsequently added
protected live UniFi producer described above supplies private receipt artifacts;
recorded producers remain direct RTSP/NVR only. Supplied receipts remain historical
consistency claims. Protect API acquisition, TLS/RTSPS, signed rights verification
and a site executor remain separate work; no such authority is inferred by a
successful plan.

## Native and recorded JPEG site probing

`fss site probe --codec jpeg` and `fss site probe-file --codec jpeg` now produce
receipts accepted by the existing JPEG site capture planner. Both reuse the native
RFC 2435 depacketizer, exact SDP selection and shared cadence observer. Static
payload 26 and dynamic payloads 96..127 are explicit selections. Only a complete
reconstructed JPEG frame counts; offset gaps, missing boundaries, invalid type or
dimensions, quantizer conflicts, source drift, expiry and inconsistent cadence
refuse. No entropy or pixel decoding is claimed. The live session preserves exact
approval, Digest, native transport limits, explicit omission accounting and the
matching TEARDOWN requirement.

JPEG has distinct approval and recorded-evidence policies binding the actual
reconstruction profile and all native JPEG limits. Its session report explicitly
names whole-frame reconstruction as the measurement basis. Existing AVC/HEVC
approval and evidence encodings are preserved. New reproducible transport fixtures
packetize the pinned baseline JPEG corpus into six fragments for three frames,
including sequence and timestamp wrapping; they retain no camera material.

**Current native validation:** all 103 focused production-source unit contracts
and all 19 real TCP loopback contracts pass with the pinned compiler and actual
core/packet/AVC/HEVC dependencies. This includes the current AVC/HEVC native-picture
changes described below, the shared recorded observer and the new JPEG paths.
These are actual source modules and native sockets, without substitute runtimes.
All 35 focused CLI plan, report, parser and redaction contracts pass. The actual
recorded-command parser and executor also produce valid observations for all three
codecs through the real bounded input reader. Both complete command-test sources
compile; execution of the full command processes remains unverified. A fresh
serialized full CLI build
was again SIGKILLed inside the existing Asupersync dependency, before FSS compiler
diagnostics. No full-workspace, rch, hardware or release qualification is claimed.

## Native probe session evidence and source isolation

`fss site probe --output session` now exposes native transport work, confirmed
picture receipts, explicit unverified-tail exclusions and remote-close uncertainty.
Default receipt-array output remains compatible with site planning. The session
completion digest binds canonical approval, receipt and native counters rather
than JSON bytes. Failed or indeterminate sessions emit no receipt or completion
witness, including failures after acknowledged TEARDOWN during final runtime
retirement. Unobserved counters remain null; derivative tail bytes are not added
again to original-wire omissions or labelled as omitted pictures.

The native plan now uses stable site/source stream identities, so distinct
same-generation cameras cannot accidentally share one ingress. Exact approvals
bind the requested output projection, native syntax/prefix policy, actual
selected codec/parser/assembly limits, transport/credential/wait limits and the
complete runtime allowance. The working reservation is 64 MiB of declared logical
capacity, not measured RSS. Existing tighter wire ceilings remain unchanged.

The adapter reuses the existing request-owned runtime and private credential
owner. It refreshes network authority and time after credential metadata work,
passes fresh owner time after nonce reads, and retains all native retirement
facts. The site-probe scope now grants only network and optional credential
access; retained-media and publication capabilities are absent. No new async
runtime, package dependency, decoder, archive or automatic reconnect is introduced.

**Validation limits:** the changed sources include ten pure plan tests, four
new evidence-rendering/canonical-witness tests, one new runtime capability test,
and fifteen command-process contracts. The command tests retain the original
nine workflows and use the repository's complete AVC/HEVC fixtures; added
cases cover markerless confirmed prefixes, forged metadata/slices, missing native
EOS, field-coded descriptions, parameter drift and missing/rejected/mismatched
TEARDOWN. These changed/new tests have **not been compiled or executed** because
the shared execution environment is unavailable. Cross-module source/API review
and schema-shape checks are not substitutes for those runs. The earlier focused
passes below apply only to their original bytes. Full CLI/runtime, rch, hardware
and release qualification remain unclaimed.

## Native picture measurement in live site probes

Live RTSP observations now share the recorded-probe AVC/HEVC configuration,
depacketization, picture assembly and cadence owners. RTP markers alone no longer
increment the live picture count. Unsupported field/MBAFF AVC and HEVC field
sequences refuse through the same native SPS admission, and owner monotonic time
reaches native fragment and picture lifetime checks.

A live sample freezes only a prefix with witnessed native picture boundaries.
The next unverified group or unfinished fragment is explicitly discarded and
accounted in derivative-byte counters; it is never counted as another picture,
promoted through fabricated EOS, or added again to original-wire omissions.
An RTP aggregation datagram is processed atomically, so the requested picture
count is a minimum subject to the hard 64-picture ceiling. Existing exact
DESCRIBE/SETUP/PLAY, scoped TCP, Digest, and acknowledged TEARDOWN ownership is
preserved. No usable receipt leaves the live owner before matching remote close.

The revised sources include 11 real-fixture observer contracts and 17 real TCP
loopback contracts, replacing the earlier 4 marker-observer and 12 session tests.
Positive paths use retained AVC/HEVC codec bytes; negative paths include forged
markers, missing syntax boundaries, field sequences, configuration changes,
strict source continuity, expiry, authority loss and remote-close uncertainty.
These revised tests have **not been compiled or executed**: the pinned formatter
parsed the seven changed backend/test files, but the shared executor disconnected
before any compiler invocation. Earlier test results below apply to their prior
source versions, not this changed measurement path. The required new loopback,
observer and recorded-probe regression runs remain pending.

## Approved native RTSP site probing

`fss_reference::site::live_probe::LiveSiteProbe` now owns one bounded native
RTSP/NVR probe from OPTIONS through DESCRIBE, SETUP, PLAY and acknowledged
TEARDOWN. It composes the existing scoped client, Digest owner, exact wire intake,
TCP transport and strict RTP observer. The same accepted SDP supplies negotiation
and receipt parameter hashes. Explicit media/channel/payload selection, stable
SSRC, sequence continuity and constant native-picture cadence must agree; no raw
SDP, media, session token or credential leaves the owner. RTCP and in-flight media
while closing are explicitly omitted and counted. Each step rechecks supplied
network authority and owner time. No clock, sleep, secret resolver, decoder,
archive or automatic reconnect is hidden in the reference API.

The native owner issues one existing site receipt only after matching successful
TEARDOWN and local socket retirement. Authority loss, deadline, malformed input,
shortfall or lost close acknowledgement returns no successful prefix and retains
explicit possible remote-session state. Cancellation retires local resources once
without sending a hidden cleanup request. Transport and omission counters remain
available without exposing original bytes.

`fss site probe --manifest SITE.json --source SOURCE --codec avc|hevc --json`
now supplies the operator entry point. With no approval it returns a pure preview;
an exact `--approve` digest binds the complete manifest, source selection,
principal and all observation limits before any credential or network access.
The approved adapter reuses the production request-owned runtime and private-file
credential/entropy owner. It revalidates credentials at socket boundaries and
again before releasing a successful result. Success is a receipt array accepted
by `site plan`; refusal reports only static identities and explicit connection,
credential-access and remote-close facts. No media archive or automatic retry is
introduced. Existing `probe-file` and JPEG site planning remain available.
See [SITE_PROBING.md](docs/SITE_PROBING.md) for the command and scope.

**Prior validation, before the native-picture measurement revision above:** 12 native
loopback contracts passed with the pinned toolchain against
the exact production site/RTSP modules, full native packet source and native core
library. They exercise AVC/HEVC, Digest, foreign realms, seven-byte request writes,
chunked responses, RTP faults, late media, close uncertainty, cancellation, clock
regression and pre-connect authority denial. Five pure production approval/preview/
receipt contracts and six existing production credential/entropy contracts also
pass. Six focused checks of the exact production parser and refusal renderer pass,
including malformed selections, value redaction and empty-input refusal. The
pure-module isolation preserves byte-identical approvals and previews
for AVC, authenticated AVC and selected HEVC. Production previews and receipt
and refusal renderings pass their full Draft 2020-12 schemas. These focused builds select
actual production modules and contain no replacement runtime or implementation.

**Full CLI integration remains unverified here.** Nine command-process contracts
are added and their test source typechecks, but no actual `fss` executable could be
built: LLVM builds, serialized compilation, metadata-only checking and the pinned
Cranelift development-backend attempt were SIGKILLed inside the existing Asupersync
dependency before FSS diagnostics. The nine command tests and shared runtime unit
tests therefore remain unrun. Changed sources pass formatting/whitespace checks;
existing unrelated repository-wide formatting drift was not rewritten. No complete
workspace, hardware or release qualification is claimed. This advances VIT-003;
authenticated/fresh receipt handling, JPEG live probing and an always-on site
recorder remain separate work. This is a standalone owner-approved reference
capability. Customer deployment under the Vittles plan additionally requires the
current FLDT rights lease and device-collection admission in VIT-010, which this
command does not yet verify; local approval is not that authorization.

## Executive summary

Franken Surveillance System now has a coherent, dependency-light Rust reference spine from immutable source evidence through canonical authority state, guarded external effects, agent situation projection, meaningful deltas, exact continuation, and progressive semantic hydration. The repository is no longer merely an architecture corpus or crate skeleton.

It is also not a complete surveillance product. Native device adapters, production media/model/graph/storage services, persistent distributed operation, every human and agent surface, complete qualification matrices, and the aggregate release root remain open. Status below distinguishes implemented reference semantics from production completion.

## JPEG site planning and shared-route admission (2026-11-04)

The site compiler now also accepts native RTP/JPEG sources, including mixed
AVC/HEVC/JPEG inventories. It emits the exact existing `fss-capture-rtsp jpeg`
plan through the new pure `capture_plan::prepare_jpeg` API. Native JPEG capture
remains the owner of its datagram custody, Digest policy, payload/channel
selection and limits: SSRC must be nonzero, SDP media index is at most 15, and
one capture is limited to 256 pictures. These observations are forwarded without
substitution; an unsupported value refuses the entire site instead of reducing
the request or emitting an accepted prefix.

JPEG plans use receipt-bound retention evidence and omit AVC/HEVC-only cadence
and independent-journal arguments. The JPEG site policy binds the reserved pins
parent and displays it as `reserved_pins_root`, including for an all-JPEG site.
Cadence remains a supplied receipt claim used for timeout sizing, not a new
native JPEG cadence-enforcement promise. AVC/HEVC-only plans retain their
existing policy, canonical field order, evidence bytes, native arguments and
report fields by direct production-source comparison.

Pure Digest reference parsing is now separate from credential-file and entropy
owners. The new adapter compiles only that pure module with the actual native
planners. Byte comparison verifies that the extracted AuthPlan body, native
credential I/O remainder, existing prepare_rtsp function, and native JPEG
parser/approval/preview code retain their original behavior apart from module
visibility/imports. Planning still reads no credentials, creates no output
directories and contacts no cameras.

Manifest admission additionally rejects duplicate RTSP/NVR routes across renamed
sources, source kinds, roles, control roots, IPv4-mapped aliases, URI unreserved
escapes, hostname case and equivalent IPv6 host spellings. Original declarations
remain in canonical identity and wire requests. Distinct virtual hosts, paths,
reserved query semantics and port declarations remain distinct. Sources sharing
a canonical literal IP must declare one consistent max_connections ceiling.
This is conservative declaration validation; it neither schedules connections
nor proves physical device identity.

Added regression coverage comprises six route/declaration tests, two native JPEG
API contracts and three site command workflows. They cover native preview
equivalence, unread Digest references, inherited admission limits, atomic
multi-source refusal, receipt order, retention-evidence changes and reserved
destination visibility/binding. The mixed AVC/JPEG fixture and strict output
schema are documented in [SITE_PLANNING.md](docs/SITE_PLANNING.md).

Focused pinned-toolchain verification passes **26 tests: all 22 site parser and
contract tests plus all four concurrent RTP probe-observer tests**. The scratch
crate roots import the exact production modules, including real RTP parsing and
SDP selection; no validators or algorithms are substituted. Exact tested-source
hashes were recorded. All five site-planning schemas pass full Draft 2020-12 checks, and
the manifest plus four supplied receipt fixture instances validate. Pinned
formatting, source-equivalence review and changed-file integrity checks also pass.
Independent review corrected the JPEG authentication projection and checked all
88 native JPEG/resource/authentication report fields.

Native JPEG API/CLI equivalence tests are added but remain unexecuted. The shared
executor repeatedly exhausted memory and disconnected during broader build
attempts; existing GitHub Actions workflows were queued when this change was
prepared. The repository-wide manifest audit also reports existing stale base
entries outside this increment; changed paths carry exact delta hashes. No full
Cargo/workspace pass, rch result, hardware measurement or release qualification
is claimed. The focused pass above does not exercise the complete capture or
site command binaries.

This advances VIT-001/VIT-002 without closing their full acceptance criteria.
Live probe production, signed rights leases, ONVIF/UniFi site onboarding,
site execution, continuous recording and retention scheduling remain open.

## Recorded native site probe measurement (2026-11-04)

`fss site probe-file` derives site probe receipts from an exact manifest, complete
recorded DESCRIBE response and RTPdump sample. Independent raw SHA-256 pins are
required for all three files. Native RTSP framing and SDP/control-route admission,
RTP/RTCP parsing, AVC/HEVC depacketization and picture assembly derive payload type,
SSRC, ordered configuration hashes, syntax-grouped picture count and constant
90 kHz cadence. Three through 4096 witnessed picture boundaries are required; sequence and timestamp
wrapping are supported. The observer rejects loss, duplication, reordering,
configuration drift, unfinished pictures, ambiguous responses and unsupported
field-coded sequences. It does not infer picture boundaries from markers alone.

The command reads only the named regular files under per-role byte ceilings,
finite I/O operations and file-identity checks. The complete bounded result follows
`fss.site_probe_observation.v1`; its `receipts` array has the existing site planner
input shape. The evidence digest binds canonical source scope, raw protocol inputs,
measurement bounds and derived output. Raw media and Server banners are omitted;
successful receipts retain the declared private route needed for planning.

This advances recorded-evidence measurement within VIT-003. A recorded response is
not a correlated live RTSP transaction, and the manifest route and chosen channel
remain declarations. Device contact, credentials, current liveness, authenticated
origin, custody, synchronized time, rights and capture authorization remain false.
Live probing with confirmed teardown, discovery adapters, site execution and
always-on recording are still open. Pixel decoding is outside this observer;
witnessed boundaries do not prove the presence of every slice or macroblock.
See [SITE_PROBE_MEASUREMENT.md](docs/SITE_PROBE_MEASUREMENT.md) for the pinned
AVC/HEVC fixtures, command example, exact bounds and refusal conditions.

Pinned-toolchain focused validation passes **16 measured-probe backend tests**,
including real AVC field/MBAFF and HEVC VUI field-sequence counterexamples, plus
**4 existing observation-kernel regressions**. The build uses the complete native
packet and HEVC codec crates, actual RTSP/site/probe modules and five exact core
modules. All 85 recorded source/fixture hashes remained unchanged through the
final build and run.

**10 CLI workflow tests pass** through a scoped dispatcher compiling the exact
production probe parser, bounded file authority, report and diagnostic helpers
against those native libraries. They verify both codec receipts, independent byte
pins, malformed/lossy/reordered/mixed streams, cadence drift, private-value
redaction, file bounds and absence of camera/credential/output effects. Their 19
recorded source hashes remained stable. The added full site-compiler round-trip
test remains unexecuted because a complete production `fss` binary could not be
built under shared resource pressure. No planner or validator was substituted to
claim that integration passed.

The observation, receipt and diagnostic schemas pass Draft 2020-12 meta-validation;
both actual successful CLI reports validate with local reference resolution, and
46 negative schema mutations refuse. Full Cargo attempts were killed under shared
memory/resource exhaustion. These focused checks do not establish a complete
workspace build, real-camera operation, pixel completeness or release qualification.

## Site manifests and exact native capture planning (2026-11-04)

`fss site validate --manifest SITE.json --json` now admits a strict, bounded site
inventory and reports its canonical identity. `fss site plan` consumes that inventory
and an exact set of supplied probe receipts to produce one atomic site preview with
the existing native RTSP/NVR AVC/HEVC capture commands. The shared planner compiles
the same production source as `fss-capture-rtsp`; native approvals, effective defaults
and preview bytes retain their existing semantics. Sensor/stream/ingress identities
derive from the stable site/source pair. Destination, authority, receive-clock and
journal coordinates bind the manifest and explicit operation epoch; timing also
binds the complete probe receipt. Operators no longer invent these values per camera.

The input contracts cover exact literal routes, optional Digest credential references,
source generations, stream roles, retention/rights references, connection declarations,
normalized zones and payment masks. Explicit typed validation precedes canonical
hashing. Receipt inventory, source generation, route, selected codec/payload/SSRC,
90 kHz cadence and parameter-set claims must be consistent. Missing, duplicate,
foreign or stale receipts refuse the whole site. Output parents must be independent;
credentials cannot overlap either complete output namespace. Sources with payment
masks or payment/payment-terminal/payment-lane zones refuse because original capture
cannot enforce masking before source retention. No accepted source prefix is emitted.

Only the explicitly named regular input documents are read, under fixed byte and
operation bounds with file-identity checks. Planning never opens credential files,
contacts devices or creates archives. Validation and refusal reports omit private
route/path values; successful plans are private operator material and retain exact
native arguments. All five versioned input/output schemas and a complete synthetic
two-source example are documented in [SITE_PLANNING.md](docs/SITE_PLANNING.md).

Pinned-toolchain focused validation passes **16 manifest/probe contracts, 10 site
command workflows, 2 shared native-planner API contracts and 41 native planner,
authentication and CLI-helper unit tests**. The command tests compare exact native
approval and preview bytes, verify no loopback connections or credential/output
files, and exercise multi-source refusal, epoch separation, malformed inputs and
unsupported kinds. All five schemas pass full Draft 2020-12 checks; input fixtures,
actual success/refusal reports and the documented example validate, with 27 negative
schema mutations refused. An outdated native route test was corrected to the already
implemented exact query/repeated-slash behavior, with approval/redaction regressions;
the production route policy is unchanged. Schema registration adds no new findings
against the pre-existing constitution diagnostics.

These builds use the actual production modules and first-party native libraries,
with selected module roots and thin test dispatchers, without replacement validators
or algorithms. They do not compile the complete effect-capable binaries. Both full
Cargo attempts were SIGKILLed while compiling the existing Asupersync dependency
under shared memory pressure, before project diagnostics. No complete workspace,
runtime, hardware or release qualification is claimed.

This advances the direct RTSP/NVR portion of VIT-001/VIT-002; it does not complete the
footage-plane epic. ONVIF/UniFi source kinds remain representable but unsupported
by this compiler. JPEG planning is covered by the extension above. A site executor, native live probe producer,
authenticated/fresh receipt handling, signed rights-lease verification, TLS and
retention scheduling remain open. SDP and parameter-set hashes identify supplied
claims and are approval-bound; this implementation does not enforce their equality
against a future live negotiation. A site digest grants no capture authority, and
existing native captures still require their own independently reviewed approvals.

## Clock-backed retained camera handoffs (2026-11-04)

`fss-scene-fuse retained-handoffs` now accepts the explicit
`fss.scene_handoffs_retained_query.v2` profile for two retained streams. It consumes
the existing opaque custody-verified package-track projection and independently
replays the pinned original clock-validation query. Exact source imports, sensors,
streams, clock bases, image dimensions and declared world/camera/calibration scope
must agree. Every target observation, including interior and tentative samples,
requires a projection of its entire original capture interval. Missing, duplicated,
unused or reordered inventories refuse the complete result.

The original source projection remains unchanged and explicitly local time. A
separate derived query supplies full common-time envelopes to the native handoff
solver. Every supplied clock candidate remains in those envelopes, even when only
one has conditional support; an optimistic single-candidate transit cannot survive
by dropping alternatives. The report includes all source/derived mappings, native
clock and solver results, and exact original query text recoverable byte for byte.

The two 1 MiB control-file reserves come from the existing 4 GiB aggregate allowance.
Initial source reads and final custody revalidation share one remaining counter;
clock parsing/replay, mapping and native solver work share one work allowance. The
deployment guard survives actual file/stdout publication, with the original deadline
and cancellation checked before each release. Clock observations and camera/clock
associations remain declared; no physical clock, identity, coverage or effect is
activated. Existing v1 additive-alignment behavior remains available.

Seven native retained-custody/replay/solver tests and nine command/publication tests
pass. The actual emitted report, selection and original clock query pass full Draft
2020-12 validation, with twenty malformed controls refused. Independent checks bind
every original/derived observation, full projection interval, hypothesis hull,
solver endpoint, byte pin and complete shared-work account. These are deterministic
native integration results, not field calibration or release qualification.
The seven library tests were rebuilt and rerun after the shared parser and fusion
continuation updates at `9c54f327`; all three newly emitted instances also validate.
The later independent RTSP/UniFi update is preserved without another full-tree test.

## Executable source-once fusion continuation (2026-11-04)

`fss-fuse --sequence` now runs up to 64 ordered observation/reset transitions and writes
one new complete canonical checkpoint. A later process resumes only with the independently
retained SHA-256 and unchanged hypothesis, numerical settings and lifetime source limit.
Exact unbinned scores, calibration artifact identities and direct-LLR representations remain
committed separately from the native accumulator, so same-bin source reinterpretation also
refuses after restart. Original input provenance and effective decision provenance are distinct;
replayed rows retain explicit accounting and contribute no second likelihood increment.

Complete batch admission, checkpoint encoding and report bounds precede new-file publication.
A rejected later transition publishes no accepted prefix and leaves the old checkpoint intact.
New checkpoint paths never overwrite existing files; file and Unix parent-directory syncing
precede the success report. A late filesystem/stdout failure can leave a new file without a
confirmed successful report. Both checkpoint and full output are capped at 16 MiB, which can
be reached before the 4096-source inventory limit. Observation time cannot move backwards.
The separate request/report schemas, complete receipts and executable first/resume examples
are documented in [FUSION_SEQUENCE.md](docs/FUSION_SEQUENCE.md).

Focused exact-source validation compiles the actual binary and pure parser/renderer modules
against native core/fusion/graph libraries, without replacement algorithms or owner stubs.
Eleven new sequence unit tests and eight existing executable fusion/calibration regressions
pass. Separate actual subprocesses produce byte-identical final checkpoints for resumed and
uninterrupted processing. Eight emitted request/report cases pass full Draft 2020-12 validation
through the unchanged nested receipt/transcript schemas; 21 malformed schema mutations refuse.
This lane exercises pure input, actual CLI dispatch, filesystem checkpoint publication and
process restart; it does not qualify the full runtime or DSR workspace. Two additional
real-process regressions are retained in `tests/fusion_sequence_cli.rs`. Their final execution
and the integrated test rerun after a concurrent shared-JSON-parser relocation could not finish
under shared memory pressure; the native core/fusion/graph libraries did rebuild successfully.
The earlier 27 focused tests (including eight parser tests before their relocation) and actual
separate-process checks are the executed command evidence, not a final full-tree qualification.

The shared supervisor also now refuses duplicate camera aliases and observations naming an
unconfigured alias before cancellation, budget charging or early threshold stops can conceal
invalid input. Three public-profile regressions cover both legacy and source-once admission
and valid two-camera ordering. Those runtime-dependent tests remain unexecuted: Asupersync
dependency compilation was SIGKILLed under shared memory contention. No full supervisor or
runtime qualification is claimed. The sequence remains caller-declared derived cognition,
with no native source-custody, authentication, rollback protection, statistical-validity or
effect-authority grant; `fss-x4a.16.9` remains open.

## Restart-safe source-once fusion checkpoints (2026-11-03)

`UniqueSourceEProcess` now exports a bounded handwritten canonical binary checkpoint and
restores it only against an independently supplied SHA-256. Restoration preserves the
full numerical configuration/state, active common-cause components, both transcript heads,
last reset and lifetime source inventory. Repeated, renamed, negative and zero observations
retain their original admission across restarts and resets; capacity is never refunded.
Malformed, noncanonical, inconsistent, oversized or unsupported snapshots refuse without
returning a partial owner. The codec performs no I/O and cannot grant source custody,
statistical qualification, freshness/rollback protection or effect authority.

Native pinned-toolchain validation passes all 42 fusion unit tests and 16 integration tests,
including ten new checkpoint contracts. Every-cut continuation parity, all reset variants,
common-cause bridging, signed evidence, independent pins, malformed/truncated envelopes,
noncanonical inventories, full 4096-source capacity and a frozen v1 golden identity are
covered. See [the format and recovery contract](docs/FUSION_CHECKPOINT.md).
This advances `fss-x4a.16.9`; retained-source and statistical qualification remain open.

## Standalone clock admission and native runtime verification (2026-11-03)

Real process execution exposed two defects in the standalone `fss-clock-align`
entrypoint: its shared output-limit constant was not imported, and its read-only
runtime context rejected the relative `.` root before any input analysis. The
command now imports the exact existing limit and supplies the absolute current
working directory to the unchanged read-only constructor. It creates no deployment
store and grants no additional capabilities or write authority.

All five clock-entrypoint unit tests, eleven real alignment/drift/validation process
tests and sixteen shared clock-owner tests pass. A relative input in a directory
with read-only permissions produces the exact historical response hash while leaving
the directory, source bytes and permissions unchanged. Negative process tests assert
the intended input-pin or work-exhaustion error, so an earlier authority failure
cannot falsely satisfy them. Five supervisor E2E contracts and all thirty-six
retained temporal command/input/report tests also pass on the actual native runtime.
These targeted executions resolve the earlier compile-memory block for these paths;
they are not aggregate release qualification.

## Producer-bound origins for retained native activity (2026-11-03)

`fss-evidence verify-activity --report-profile producer-origins-v1` selects the
separate `fss.activity_verification.v2` report. Only a successful native
`VerifiedActivityObservation` can construct its private verified projection, after
the existing original-source custody, deletion/privacy authority, exact role
membership, independent JPEG/model replay and unchanged-ledger checks. Public
claims, origin maps, deserialization and self-consistent hashes cannot construct
that verified type.

The projection carries the exact Estimated/Derived KnowledgeCell, native producer
algorithm/generation/receipt, every anchor coordinate including privacy epoch,
committed journal root and all eight payload/authority/full-revision roles. Original
retained JPEG bytes are Observed content; capsule metadata, decodes, model results
and invocation receipts remain Derived. Same-content roles survive independently,
and the cell preserves every distinct content/origin pair. A recipient checks an
untrusted claim against an independently obtained native observation; all role,
origin, cell, producer, anchor and history coordinates must match. Canonical bounds
and encoding failures return an error before hashing.

Default and explicit v1 reports retain their existing bytes. This opt-in projection
does not authenticate physical scenes, capture-time or calibration assertions, grant
an effect premise or future custody lease, or replace negotiated agent-session
protocols. The broader producer-origin bead remains open for other producer families,
effect consumers and cross-import laboratory trust.

All nine native recorded-activity contract tests pass, including real retained JPEG
imports, equal-byte role preservation, changed authority revisions and producer
coordinates, relabeled or structurally stripped cells, omitted roles, and bounded
canonical refusal. Existing cancellation, cold retry and custody failures also pass.
All fourteen fresh-process activity CLI tests pass, including independent reconstruction
of the transferred claim and re-verification against the actual native owner, deterministic
pinned repeats, unchanged default/explicit-v1 bytes and custody/output/profile refusals.
The actual emitted report and nested projection pass full Draft 2020-12 validation;
sixteen malformed projection controls are rejected by both schemas. Structurally valid
forgeries still require the native owner's exact comparison; a schema is not authentication.

## Clock replay with currently adopted camera calibration (2026-11-03)

`fss-scene-fuse retained-calibrated-match` now accepts the explicit retained-motion
query v2 profile. It independently replays the pinned original clock query against
the semantic FSSCAL identity, currently adopted sensors, actual poses and intrinsics,
and prepared pinhole or native radial-rectification image domain. Every original
clock candidate remains in the complete mapped capture intervals. Source identity,
interval inventory, uncertainty, validity, span and requested time are checked before
JPEG decoding; final source, privacy and adoption/withdrawal revalidation remains
mandatory and the deployment guard survives actual report publication.

The separate `fss.scene_feature_match_adopted.v3` report retains the complete clock
replay, exact original query text and source mappings alongside the adopted
calibration, native motion geometry and read/work accounting. The 1 MiB sidecar
reserve comes from the existing 4 GiB source allowance. Existing adopted v1/v2
inputs retain their previous reports and semantics. Temporal features remain
ineligible for static atlas publication. Replaying clock observations does not
authenticate their source custody or associations, establish physical synchronization,
or activate a camera clock, calibration, identity or effect.

Five new tests execute the actual retained-import, calibration-adoption, source-owner,
runtime and publication paths. They pass pinhole/radial success, exact scope binding,
altered sidecar and full-interval refusal, unsupported-hypothesis hull widening,
current adoption/source custody, shared work, cancellation and complete-output limits.
Both emitted native report variants also pass full Draft 2020-12 schema validation.
The complete focused calibrated command/input/report/atlas regression run passes
71 tests, including the five new clock tests and the temporal atlas refusal.

## Validated clock hypotheses in retained motion reconstruction (2026-11-03)

The explicit `fss.scene_feature_motion_match_retained_query.v2` profile now bridges
native clock validation into actual retained multi-camera motion matching. A shared
strict owner independently pins and replays the original clock-query document; a
serialized success report cannot substitute for its observations. Every original
candidate, including unsupported and unresolved alternatives, contributes to the
conservative capture-time hull consumed by the native temporal association and fit.

The adapter binds the original twin/world digest, exact camera pose and intrinsics,
prepared image domain, rig calibration/image generations and declared sensor,
stream and clock bases. Each selected target capsule must match a complete original
projection interval. Zero additive offsets prevent a second timestamp adjustment.
The full mapped inventory must satisfy camera validity, per-exposure uncertainty,
capture-span and requested-time policy before source decoding. Final owner snapshots
repeat the binding and current privacy/source checks after report serialization.

One parent work account covers parsing, native replay and motion reconstruction.
The clock sidecar reserves its 1 MiB maximum from the existing 4 GiB source-read
allowance. Separate v2 motion and embedded-replay schemas preserve version1 bytes
and standalone clock-report limits. Output includes the exact original clock-query
text, every native trial and projection, and all original-to-common source interval
mappings. The source-clock association remains declared; replay does not establish
physical synchronization, authenticate clock-query observations or activate a clock.

An exact-source harness linked native core, geometry, twin, graph and MJPEG libraries
and passed 85 tests, including seven new clock-to-motion adapter regressions and
three shared-owner replay regressions. It executes strict input admission, actual
native scans, full retained-view binding, temporal matching and rendering. Scope
substitution, narrowed original intervals, unsupported-candidate hull widening,
uncertainty refusal, shared-work exhaustion and live cancellation are covered.
The subsequent thirty-six-test native temporal run includes the two real
retained-owner regressions for successful replay and pre-derivative pin/interval
refusals, plus source/privacy, cancellation, work and complete-output checks. These
now execute the actual runtime and source owners; the original limited harness
alone did not qualify those boundaries.

## Source-once fusion in the supervisor (2026-11-03)

`fss-event supervise --root DIR --site SITE --plan PLAN --unique-sources N`
now selects the explicit bounded source-once profile, with one through 4096 declared
source identities over the complete process lifetime. The typed
`run_unique_source_supervisor` API uses the same execution path. Repeated or renamed
calibrated evidence contributes no second signed likelihood increment, including
after resets. Exact original sensor, label and unbinned score commitments prevent a
source from being reinterpreted even when two scores occupy the same calibration bin.
Raw and numerical inventories commit together after complete admission, survive
resets and refuse capacity overflow without exporting an accepted prefix.

The separately versioned output includes complete source accounting, every original
and effective query commitment, inner fusion history, raw detector commitments and
configuration. Empty runs and immediate cancellation still bind the configuration
and source allowance. Nonnumeric diagnostics retain explicit absent source keys;
reset windows do not consume observations they never execute. Default and existing
transcript-only output remain unchanged. This mode consumes caller declarations;
retained source custody and qualified statistical independence remain separate.

A limited harness compiled the actual private strategy, verbatim pure per-window
transformation and original report/serializer code against native core/fusion.
Replay, same-bin reinterpretation, transactional conflict/capacity refusal, resets,
neutral diagnostics, zero-transition configuration and receipt substitution checks
pass. Default and transcript-only bytes exactly match the prior original renderers.
Eight emitted new wrappers, eleven nested source receipts, eleven nested fusion
transcripts and both legacy transcript wrappers pass full Draft 2020-12 validation,
with five negative mutation controls. Authored CLI/E2E contracts cover selector
errors and refusal after an accepted prefix without report export. The subsequent
five-test native supervisor E2E run now passes, including source-once replay and
reinterpretation refusal, selector admission, cancellation/drain and actual CLI
report parity. The original limited harness excluded those outer runtime boundaries.

## Bounded source-once sequential fusion (2026-11-03)

The opt-in native `UniqueSourceEProcess` prevents a declared source from adding a
second signed likelihood increment under a new observation alias or after a numeric
regime reset. It validates the complete original query and exact binding inventory
before filtering. Positive, negative and zero calibrated observations each consume
one canonical source identity; neutral diagnostics may explicitly lack a source.
Conflicting immutable source semantics or an exhausted lifetime allowance refuse
the whole step without changing numerical state, either receipt chain, or inventory.

The selected allowance is one through 4096 sources and is never evicted or refunded.
Every original alias receives explicit admitted, already-admitted or nonnumeric
accounting. Receipts bind original/effective queries, all bindings/dispositions,
complete inventory, capacity and independently bounded inner state. Empty inventories
also have an inspectable capacity-bound identity. Historical `SequentialEProcess`
constructors and numerical bytes are unchanged. This is declared-source replay
control, not physical custody, independent errors or statistical qualification.

All 32 native fusion unit tests and 16 contract tests pass, including twelve new
source-once regressions for renamed/repeated evidence, signed increments, conflicting
aliases, neutral observations, source limits, resets, marker aliases and receipt
identity. The new receipt meta-schema also passes full Draft 2020-12 validation.
This advances the sequential fusion work in `fss-x4a.16.9` without closing it.

## Fail-closed agent decision identities (2026-11-03)

World envelopes, situation frames and situation capsules now propagate canonical
encoding refusal through their already-fallible digest APIs. Previously an oversized
text field could make distinct validated-looking objects return the successful
SHA-256 identity of an empty byte string. These identities feed control plans,
situation seals and meaningful deltas. Knowledge-cell admission now also verifies
that disclosed claim/statement and nested state-basis text can be encoded before
its infallible component digest becomes available.

Valid canonical bytes and domains remain unchanged. Exact text-size boundaries and
large aggregates of individually valid cells remain admitted and identity-distinct.
Withheld statements retain their fixed redaction marker without inspecting their
private content or length. Two native baseline regressions reproduced the old
failures; after the fix all 182 core library tests and 186 tests across six affected
core contract targets pass. Two reference regressions cover effect seals, projection,
publication and meaningful-delta refusal, but remain unexecuted behind the previously
recorded Asupersync build limit. This hardens live decision identities; it does not
complete producer-origin authentication in `fss-gefi6`.

## Cross-session clock validation through the operator CLI (2026-11-03)

`fss-clock-align` now accepts the additive `fss.clock_validation_query.v1` profile
and calls the existing native cross-session validator. One frozen camera/clock,
world, fit and hypothesis inventory is evaluated against the original search and
one through eight additional disjoint passages. Global source/evidence reuse,
per-camera exposure reuse, scope overrides, overlapping passages and reversed
clock ordering refuse the complete request.

The report preserves every native trial, unresolved or unsupported alternative,
per-session support and up to 128 requested interval projections. Every time hull
includes all supplied hypotheses; favorable validation cannot prune uncertainty.
Projections outside the declared capture windows remain explicitly marked. A single
native work account and the real owner cancellation probe cover all sessions and
bounded report construction. The complete wrapper and newline share the 8 MiB
output ceiling; no partial successful report is emitted. Exit 0 requires shared
support, exit 3 retains a complete unsupported inventory, and exit 2 is refusal.

Native geometry clock-validation contracts pass 10/10. An exact-source harness
compiling the original parsers, analysis/rendering functions and tests passes
26/26, including nine new validation cases. Three actual supported, unsupported
and unresolved response examples pass all nine full Draft 2020-12 query/report/
response checks and exact digest checks. Both old offset/drift fixture responses
match the previous owner bytes exactly; their hashes are now regression assertions.
The four new process contracts and full CLI runtime execution remain pending after
the Asupersync build was killed at the shared memory limit. This advances
`fss-x8j0v` without closing operational calibration: input custody, associations and
calibration remain caller assertions; physical clock activation, retained timeline
integration, continuous coverage and effect authority are not established.

## Explicit supervisor transcript output (2026-11-03)

`fss-event supervise --root DIR --site SITE --plan PLAN --transcript yes` selects
`fss.supervisor_transcript_report.v1`: the unchanged historical report, ordered
fusion/reset transcripts, and an independently bound deterministic supervisor
receipt. The default JSON and numerical receipt bytes remain unchanged. The new
receipt includes exact report context, window identity, degradation/occlusion and
cancellation details while excluding wall latency. Other supervision modes refuse
the selector. This remains the caller-score simulation, not retained source proof.

A scratch harness compiled the exact original report types, complete sealer and
renderers, JSON primitives and transcript module against native core/fusion. Source
substitution, deterministic replay, reset ancestry, cancellation, oversized context
and every serialized binding passed; default output exactly matches the baseline
`e2eb5ce` renderer. Full Draft 2020-12 validation passed three emitted wrappers and
nine nested transcripts, including negative schema cases. These checks exclude the
execution function, deployment and CLI dispatch. The native supervisor E2E contract
was extended, but remains unexecuted: both a one-job runtime test build and a
one-job metadata-only CLI check were killed in the shared Asupersync dependency
before reaching the changed CLI code. Full runtime/process qualification remains
pending; no successful full build is claimed.

## Evidence-bound sequential fusion transcripts (2026-11-03)

`SequentialEProcess` now refuses an observation for another hypothesis before any
state change. Every accepted observation or explicit reset publishes an immutable
transcript binding its predecessor, actual fusion query/decision or reset arguments,
full hypothesis/configuration/numerical state, and complete supporting-domain
inventory. Reset clears the active numerical regime while retaining history.

Historical numerical step digests retain their original bytes. The separate state
and transcript domains use fixed-width fields, exact text hashes and constant-size
inventory folds, preserving context even when an oversized reset exceeds the old
encoder's text ceiling. Exact ordered input replay reconstructs the transcript.
This advances `fss-x4a.16.9`; it establishes neither source custody nor a qualified
test-supermartingale, and supplies no effect authority. The Ville formula remains
conditional on its separately established statistical assumptions.

All 20 native fusion unit tests and 16 contract tests pass. Eleven new regressions
cover hypothesis/refusal isolation, source and policy substitution, ordering and
replay, reset ancestry, historical numeric golden hashes, and oversized reset
arguments preserving hypothesis, configuration and subsequent numerical state.

## Order-independent provenance transition checks (2026-11-03)

`KnowledgeCell::verify_no_evidence_laundering` now checks every recorded origin of
each shared canonical content identity. Reordering duplicate digest references,
dropping a restrictive origin, changing both the cell class and its origin label,
or toggling the legacy noncanonical laboratory flag can no longer conceal reuse.
Unchanged origin sets, ordinary derivation, fresh evidence and distinct digest
algorithms retain their previous meanings. Existing canonical bytes are unchanged.

The three original exploit regressions failed against the previous implementation;
the complete native `provenance_contract` target now passes all 79 tests. Two further
regressions cover both production delta-classification entry points; their native
execution remains pending after the shared environment killed the larger
Asupersync dependency build. The provenance registry checker and pinned formatting
also pass. This advances `fss-gefi6` without closing it: producer-authenticated
origin catalogs and negotiated wire propagation remain separate unfinished work.

## Requested-count detection from continuous HTTP MJPEG (2026-11-03)

`fss-capture-reconnect sentinel-prefix` now handles an HTTP camera that keeps its
multipart response open. Under its separate exact outer approval it acquires one
generation until the requested number of complete JPEG parts is acknowledged, then
closes the socket and analyzes only the first N frames. It does not wait for peer EOF,
manufacture an ended history, infer capture time or renew a source reservation.

The new native `HttpPrefixSentinelPlan` composes the existing HTTP importer and
long-sentinel detector/retention owners. Every received original byte remains in
source custody, including additional complete read-ahead frames and a partial tail.
The independent import ceiling covers all those originals; read-ahead is explicitly
reported outside the selected range. Native framing completion, if already present
in the pinned bytes, remains separate from acquisition completion or peer EOF.
Release rechecks the original archive, every imported capsule, full destination source
closure and current privacy. Native model calls remain capped at 64 with shared pools.

A typed durable-import observer emits the exact import identity and offline analysis
argv before the first model call. Sink refusal stops before analysis while preserving
the cold-verifiable import. Source-prefix, import, analysis and retained replay handles
support explicit offline continuation without camera reacquisition. These are new
bounded invocations, not replenishment of the live process's remaining budget. The
ordinary importer's pure parser/approval/preview is now reused without changing its
existing bytes or execution behavior. `fss-infer package-detect` and `sentinel-replay`
also accept the selected bounded model-output ceiling; default native limits remain
unchanged and both cold continuations carry the original selection.

Eight native core regressions, three real-process open-socket contracts, two parent
admission/continuation cases and native CLI output-reservation regressions cover
source/pending/count refusal, first-N/read-ahead separation, current authority/privacy,
unsampled-tail corruption, progress sink failure, exact retries and replay after loose
inputs disappear. Source/API reviews and pinned formatting passed; native execution of
this new prefix composition remains pending. The full public schema catalog resolves
134 schemas and 2200 references with no metadata/reference errors. This implements a
bounded live-capture/perception slice of FSS-049/FSS-078, without qualifying detector
quality, continuous coverage, event/effect authority or production operation.
See `docs/HTTP_PREFIX_CAPTURE_SENTINEL.md`.

## Live ended HTTP capture into retained native detection (2026-11-03)

`fss-capture-reconnect sentinel` now composes the actual native camera owner with
HTTP-history trained detection and retained cold replay. One exact outer approval
binds the original capture plan, explicit camera/time assumptions for every reserved
generation, pinned model, destination, sampling and effective resource bounds. Model
and selected contract validation and canonical path admission precede camera contact.
The deployment is not created during model preflight. Existing archive paths refuse
live recapture; no transcript parser or subprocess joins the native owners.

A typed capture receipt authenticates every started connection, exact original prefix,
durable/released history boundary, source/clock/retention/generation inventory and
terminal state. Pending publication, unpublished bytes, an unfinished prefix or failed
output cannot produce a consumable history. Only satisfied settled capture advances
automatically. Earlier failed generations stay explicit when a later native retry
satisfies the request; a terminal failed request instead emits unapproved offline argv.
Unused reserved generations are omitted without refilling any analysis allowance.

The command publishes exact offline-history continuation argv before imports and
per-generation retained `fss-infer sentinel-replay` argv after complete analysis. Its
model/preflight/import work, framing and archive-read accounts remain nonrenewing
across capture and processing. The native capture still owns its independent network
deadline and any approved storage-only grace. Parent deadlines are cooperative at
phase/I/O boundaries, not preemption of native work.

Five parent admission/continuation/output tests, extended typed-receipt cut-point
contracts and three real-process loopback contracts cover complete stationary capture,
wrong approval/model before I/O, partial source refusal with durable continuation,
no-recapture admission, retained replay without loose inputs and CLI JSON schemas.
Source/API review and pinned formatting passed; native execution of this new composed
path remains pending. The existing failed-prefix HTTP sentinel fixture now expects
three fully delimited originals, preserving the native importer's truncation behavior.
This is a finite ended-response slice of FSS-049/FSS-078; it does not claim continuous
camera coverage, detector quality, event/effect permission or production qualification.
See `docs/HTTP_CAPTURE_SENTINEL.md` for commands and recovery boundaries.

## Explicit learning recovery by replacement sessions (2026-11-03)

`fss explain --learning-root` and the equivalent MCP request now make a retained
learning capture accessible to a currently admitted replacement session of the same
principal and immutable mission. The original session may be cancelled or expired.
Both complete mission publications must agree on principal, stable mission identity,
site, mission statement and objective. Possession of a learning root or a matching
mission label supplies no authority.

The existing selected-source reader verifies the original session, workspace, plan,
episode, feedback and learning custody under fresh current explanation/read/privacy
admission. It preserves the original captured session and evidence position separately
from the current response session and anchor. Reads do not reopen the original owner,
write or rebase a workspace, refill budgets, promote learning, or broaden automatic
orientation/handoff discovery into other sessions.

Three real-process regressions cover cancelled and expired original owners, exact
CLI/MCP parity and byte-stable cold retries, current-vs-historical provenance, immutable
read-only stores, same-label/wrong-objective and foreign-principal refusal, revoked
grants/privacy, closed or expired replacement sessions, and missing current mission
custody. The existing selected-learning regression retains missing/corrupt historical
closure checks. Native execution at `3348842` passed the expired-original recovery,
current owner/mission/grant/custody refusal, existing exact selected-learning explanation
and cold captured-learning CLI/MCP recovery cases. The cancelled-original regression
successfully read its selected capture, then failed because the fixture asked for a
nonexistent `anchor` field. That fixture now checks the registered `inputAnchor` and
`basisAnchor`, including equality with the authenticated retained experience basis;
its full native rerun remains pending. Evidence: run `41655137973`, job `125983315450`.
The broader agent-effects target had 27 passes and three failures, including that fixture;
these scoped results are not a complete gate pass. Source review, pinned formatting and
staged manifest checks passed. This is the explicit historical-read slice of FSS-232,
not automatic discovery or learning promotion.
See `docs/historical_learning.md` for exact commands and admission requirements.

## Motion-independent trained detection across HTTP histories (2026-11-03)

`fss-sentinel-http-history` now connects an exact ended HTTP reconnect history to the
native RGB detector without requiring a foreground-motion candidate. It imports every
complete original JPEG first, then allocates whole detection bursts round-robin across
actual imported recordings under one whole-history inference allowance. Separate
bursts and reconnects retain independent tracking; stationary images can reach the
model, while class scores remain uncalibrated.

Every selected connection stays visible, including empty and failed responses,
incomplete JPEG prefixes, recordings too short for a burst and recordings skipped by
the inference ceiling. Source, pixel, JPEG, detection-head and native report resources
share one residual pool; no reconnect refills it. All imports precede model work and
all computations precede optional retention. Current original HTTP, destination media,
source capsules and privacy are rechecked before the complete result is released,
including entirely unsampled recordings and suffixes.

The pure CLI preview binds exact source/model pins, explicit sensor/capture assumptions,
paths, principal, sampling, retention, native backend and resource limits. Approved
retention uses the existing complete native report/model/recipe owner and emits cold
`fss-infer sentinel-replay` commands that work from verified destination custody after
the capture archive and loose model go offline. Interrupted imports and retentions
reconcile through those existing owners on exact retry. The motion-based HTTP watch
formats and existing RTSP sentinel resource semantics are preserved.

The pinned native run at `6ff59b8` compiled this implementation and passed all 13
sentinel binary contracts, the real-process capture/import/inference/cold-replay
contract, both shared-pool contracts, all eight legacy HTTP-watch core contracts and
its CLI contract, and all 17 RTSP campaign sentinel/HEVC/plan contracts. Nine of ten
new core contracts passed; the remaining assertion expected a fourth frame after a
truncated MIME delimiter, while the native importer correctly released only the three
fully delimited frames. That fixture expectation is now corrected without changing
the importer; its native rerun is pending. Evidence: run `41598188819`, job `125794756307`. The workflow was
cancelled after these groups completed; these are scoped results, not a full gate pass.
Independent source reviews, pinned formatting and a narrow pinned-rustc report-format
check also passed. No live-camera, detector-quality, event, absence,
continuous-coverage or production qualification is claimed.
The two strict public projection schemas match the actual source renderers; the
offline catalog resolves 132 schemas and 2077 references with zero metadata/reference
errors. Representative positive/negative shape checks passed. The separate schema
constitution gate still reports existing registry drift.
See `docs/HTTP_HISTORY_SENTINEL.md` for the complete operator workflow and limits.

## Durable operator cancellation of agent sessions (2026-11-03)

`fss cancel --session` and the MCP `cancel` session target now expose AOP-010 session
revocation under fresh owner authority and an exact preview approval. The bounded
preview preserves clocks, journals, pins and spent allowances. Approval atomically
retains the complete original request and the session's closure tombstone in one
private journal command, clearing aliases and preventing old handoffs from reopening
the identity. Existing prepared-operation cancellation remains a separate target.

An exact cold retry recovers the original approval and cancellation receipt even after
later journal entries, without appending a new tombstone. A verified lagging ROOT pin
can be repaired only by an approved invocation. Expiry does not substitute for an
owner-approved cancellation. Current owner, capability, contract basis, site lineage,
source custody and exclusive writer admission remain mandatory.

Plans, pending external obligations, follow progress, coordination and work history
remain retained. The response identifies the outstanding inventory at the original
approval position; session revocation does not settle an effect or prove delivery.
An admitted same-mission replacement session can reclaim a closed owner's live work
claim with a new fencing incarnation and the existing progress intact.

The pinned native run at `6ff59b8` passed all four journal contracts, the MCP request
mapping contract and five of six real-process owner contracts. The remaining contract
exposed a separate MCP server dispatch gate that omitted `CancelSession`, despite
accepting its request. That gate now routes both preview and exact approval to the
same native owner, with a server regression proving notifications cannot execute the
operation. The real-process helper exposes transport refusals directly. The original
authority, exclusive-target, retained-obligation and approval contracts remain intact.
The post-fix native run at `6c876d2` passed all four journal contracts, all six
CLI/MCP integration contracts (including the formerly failing parity case), and both
MCP mapping/actual-dispatch contracts. Evidence: run `41651088223`, job `125969111863`.
The overall workflow later timed out/cancelled in other groups; these are the exact
completed cancellation results, not aggregate qualification. Independent source review
and pinned formatting also passed. See
`docs/session_cancellation.md` for the operator workflow and reference bounds.

## Exact learning recovery across handoff rebases (2026-11-03)

An exact plan-targeted `create_learning_proposal` retry now recovers its original
feedback, experience and learning roots after a handoff advances the session anchor.
Recovery searches only the bounded, currently admitted native learning inventory and
this session's retained workspace anchors. It authenticates the original source closure,
principal, mission and contract basis; changed statements, evidence or dispositions
remain distinct requests with the current anchor.

Missing or corrupt historical custody cannot cause a replacement publication. Missing
learning custody reports the original retained feedback as partial; missing feedback
custody refuses. Current session, feedback capability and private-scope checks still
apply before discovery or disclosure. Captured learning remains advisory and grants
no effect or policy-promotion authority.

The existing real-process CLI/MCP learning contract now covers normalized evidence,
exact root stability after rebase, missing feedback/learning slots, revoked current
admission, and materially different requests. Two independent source reviews and the
pinned formatter passed. Native reference and CLI targets compiled in hosted run
`41596340186`, job `125784472561`, with custody, cold-supervision, event-recovery and
multipart-upload groups passing. The expanded learning-specific regression passed
in the subsequent native run at `6ff59b8` (`41598188819`, job `125794756307`, 12.12s).
The earlier local Asupersync dependency build exceeded this shared host's available
memory headroom and was stopped before project diagnostics. The prior main revision's
native run reproduced the exact-retry defect; no production qualification is claimed.

## Multipart recording continuation (2026-11-03)

Incremental dwell now accepts completed partitioned MJPEG, AVC and HEVC imports.
A version-four checkpoint binds a bounded canonical inventory of the exact original
import identity, aggregate root, metadata and ordered part roots. Each part remains an
independently ledgered publication; the inventory adds one checkpoint child without
combining a long recording into an oversized publication batch. Flat-source v1/v2/v3
recipe and checkpoint bytes remain unchanged.

Hot steps and cold process continuations preserve the original cumulative source,
pixel, tracking and optional health allowances. Native video completion still requires
validated decoder drain. Cold opening reconstructs the exact inventory from current
retained source authority, and missing or changed inventory, source parts, original
principal or recipe refuse. Cached owners cannot reconstruct deleted custody. The
existing deletion closure reaches the inventory, checkpoints and original part roots.

Eight native regressions and two real-process CLI contracts cover codec continuation,
whole-recording report/proposal identity, delayed output, temporal gaps, exact retries,
resource and authority refusal, forged inventories, missing custody and deletion.
All ten new regressions passed in the pinned native hosted run, together with all
82 long-dwell and 34 watch-stream CLI contracts. The core implementation also passed
independent code review and the pinned formatter. The overall workflow failed in
other existing ONVIF, learning and policy checks; these scoped results do not establish
production qualification. Evidence: GitHub Actions run `41563222067`, job `125695702425`.
See `docs/incremental_dwell.md` for formats and operator commands.

## Alert reconciliation after source loss (2026-11-02)

`fss-alert reconcile` exposes the existing operation-addressed owner-attestation contract
without rebuilding an agent orientation from old media. An intact preparation and durable
effect/obligation journals can now be reconciled after the original event source is missing or
corrupt. Preview returns the exact plan and approval command; approval retains the attestation
root-last before settling the existing obligation. Exact cold retries append no duplicate
transition, and changed actor, statement, evidence or outcome cannot reuse the approval.

The output preserves `operator_asserted` provenance, reports that cited evidence custody was
not inspected, and does not claim independent provider verification. It performs no network
dispatch. Prepared operations, stale or missing authority, corrupted journals and unavailable
retained reconciliation proof still refuse. The prior canonical agent command and its approval
identity remain unchanged. See `docs/alert_lifecycle.md` for the operator workflow.

All seven new real-process contracts passed in the pinned native hosted run, as did the
complete 16-test alert CLI group and three owner-contract tests. Source formatting and
independent review also passed. Evidence: GitHub Actions run `41563222178`, job
`125700093921`. Other workflow checks failed; these scoped results do not qualify a
provider or production release.

## Retained RTP/JPEG imports for native analysis (2026-11-02)

`fss-import-rtsp jpeg` connects an independently pinned native datagram prefix to
the ordinary retained MJPEG, pixel, feature and scene owners. The destination
retains every selected original root, metadata record and payload alongside the
reconstructed images, exact native frame source maps and replay diagnostics.
Current retained reads recover that original chain and reproduce the native
JPEG stream; an intact derived image cannot replace missing or damaged original
packet evidence. Completed imports remain usable with the source archive offline.

The request explicitly binds the physical sensor/stream and mapping evidence,
complete source prefix, configuration and replay interpretation, destination
receive time and independent operation bounds. Capture time remains unknown.
Packet gaps, discarded images, cached quantizer ancestry and incomplete tails
remain visible. Prefix exhaustion grants no EOF or coverage claim, and JPEG
entropy validity remains the downstream decoder's responsibility. Existing
AVC/HEVC and HTTP contracts are unchanged.

Publication uses the existing ledgered root-last file owner, including typed
multipart publication and exact interrupted retries. Source and current import
authority revalidate before publication; exact retries verify committed custody
without repairing damaged originals. Preview is pure and opens no storage or
network. Approved execution requires the exact plan digest, an existing source
store and a distinct destination store. Current destination privacy still governs pixels.

All **11/11** genuine public-owner integration tests pass with the pinned runtime.
The import command passes **27/27** tests (six new JPEG cases and 21 existing
regressions), all **5/5** new actual-process JPEG tests, and all **3/3** existing
RTSP import process regressions. They execute actual packet publication, cold
retained verification and native
pixel decoding, including independent luma-oracle comparison after source archive
removal, current masks, quantizer ancestry, gap/tail accounting, limits and
cancellation, source corruption, and forced multipart interruption/recovery.
The production importer command and new CLI integration test pass strict scoped
Clippy against the actual compiled dependencies. The full importer bin test
configuration retains five unrelated existing test lint findings.
Initial import and later cold verification share the same intrinsic replay-work
ceiling. Read reservations describe import-managed original/custody payloads,
not total filesystem I/O or a calibrated memory/latency measurement.

All four actual plan/import/retry/partial-tail JSON outputs pass the strict
Draft 2020-12 operator schema. Exact retry root, manifest, origin proof and
interpretation identities agree, as do plan-to-receipt request and approval pins.
The offline catalog resolves **130 schemas and 1,995 references with zero
errors**; the separate constitution scan retains the same 43 existing findings.
See `docs/RTSP_JPEG_IMPORT.md` for the complete workflow and operational limits.

## Native JPEG replay from copied original custody (2026-11-02)

`DetachedDatagramPrefix` verifies an independently pinned complete datagram
chain from original objects retained outside the capture publisher. Every
canonical root, metadata record, payload, predecessor coordinate, channel and
receive ordering is checked under explicit reader authority and finite bounds.
The sealed owner caches only metadata; subsequent original reads revisit
current custody. `DatagramJpegReplay::new_detached` and `step_detached` use the
existing native scheduler, receiver and provenance binding without changing
source or interpretation identities. Cached quantizers, duplicates, timers and
incomplete-prefix accounting remain exact. Canonical frame source-map bytes can
also be exported through the existing encoder with frame/hash/work checks.

The complete native JPEG target passes **118/118 tests**, including nineteen
new detached/source-map cases. The genuine reference datagram-archive suite also
passes **55/55 tests** with the pinned runtime. Publisher-backed and detached
replay agree on
all native events, reconstructed images and provenance, including cached
quantizers, sequence wrap, reordering, duplicate originals, RTCP and partial
tails. Missing or modified original objects, malicious reader returns, exhausted
work, cancellation, deadlines and wrong pins refuse. Strict scoped Clippy reports
one preexisting `explicit_counter_loop` finding in unchanged `rtsp/message.rs`;
the new source has no reported lint findings. This primitive verifies selected
copied bytes, not original publication durability, later capture observations,
physical camera identity or calibrated time. The retained MJPEG command bridge
uses this sealed owner; see `docs/RTSP_JPEG_IMPORT.md` and
`docs/jpeg_datagram_reconstruction.md`.

## Adopted radial reconstruction and atlas export (2026-11-02, command integration)

The adopted-camera commands now execute native radial correction before stereo,
multi-camera and moving-feature reconstruction, and before static localization
atlas export. An explicit `fss.scene_camera_rig_adopted.v2` selects this profile;
every declared source matrix, original domain, semantic lens basis and two-term
Brown coefficient vector must match the sealed current calibration exactly.
All maps compile before decoding. Actual corrected domains, dimensions, maps,
exposures and privacy receipts bind back to those plans before geometry runs.
The target grid remains the refined original camera grid. Mixed rigs may retain
direct images only for zero-radial cameras. Original v1 contracts and FSATLAS1
remain unchanged.

New v2 reports and atlas manifests preserve original and corrected provenance,
conditional camera covariance, coverage exclusions, all native alternatives and
unresolved components. Full interpolation and descriptor support must be allowed
by current privacy. Original-source, current-privacy and adoption/withdrawal
checks still precede publication under the exclusive deployment owner. Absolute
camera and landmark error remain unknown; these outputs activate no calibration,
twin revision, identity or effect.

Genuine pinned-runtime execution now passes **267 tests** across the reference
calibration owner (**20**), adopted rig library (**4**) and complete scene command
binary (**243**). This closes the earlier execution gap for retained adopted
matching and atlas command owners. The final report-helper source also passes
its **14-test** focused rerun, a subset of the scene suite, and scoped strict
Clippy passes. The new command cases exercise real retained JPEG/adoption paths,
model mismatch and folding refusals, privacy, changed authority, source
corruption, bounded work/output, cancellation and exclusive publication.

Independent distorted JPEG fixtures produce 49 solved stereo points, 56 solved
multi-camera components (40 complete triples, one unresolved component), and
49 solved stationary trajectories (30 unresolved components). Unresolved cases
retain the existing non-success analysis outcome. At authored depth 10, maximum
nominal depth error is 0.666667 source units; maximum absolute stationary velocity
component is below `1.46e-13`. These fixture measurements do not establish physical
accuracy. The static atlas contains 49 landmarks, two references and 98 bindings
in 13,841 bytes and passes native decode and exact re-encoding. Privacy controls
exclude 640 interpolated output pixels while retaining original exposures.

All four complete actual command reports and the exact atlas manifest validate
against the new schemas, including exact serialized body/manifest digest checks.
The catalog resolves **129 schemas and 1,958 references with zero errors**;
all v1 schemas remain unchanged. See `docs/ADOPTED_LENS_RECONSTRUCTION.md` for
the complete model declarations, compatibility and reconstruction/export workflow.

## Adopted radial camera geometry (native integration)

The sealed calibration owner now has an explicit
`NativeRadialRectification` image profile. The new
`resolve_scene_calibration_for_rectification` entrypoint verifies the same exact
FSSCAL01/02 bytes, original camera inputs, physical sensors, current adoptions
and withdrawal history as the existing pinhole resolver. Its
`rectification_spec` derives the two-term Brown model `[k1, k2, 0]`, zero
tangential terms, original source image domain and semantic calibration pin.
Both source and target matrices/grids are the refined original camera values;
radius and luma interpretation remain explicit owner declarations.

`SceneRig::from_retained_rectified_calibration` projects that matching profile
into fixed virtual pinhole geometry. The original resolver, rig constructor and
semantic identity bytes remain strict original-pinhole contracts. Cross-profile
use refuses even for zero-radial coefficients. Native map compilation, actual
pixel/privacy receipt binding and final source/adoption revalidation remain the
caller's responsibility; this API does not certify raw pixels as corrected.
Local covariance stays conditional and absolute camera error remains unknown.

The genuine reference owner suite executes successfully: **20/20 tests pass**,
including all six new radial controls and fourteen prior original-profile
regressions. These cover exact model derivation against independent scalar
projection, native folding/radius admission, current authority and withdrawal,
original-input/receipt custody, profile separation, cumulative allowances and
cancellation. The genuine CLI library also executes all **4/4 typed-rig
regressions** successfully, covering virtual geometry, mode handles, basis and
full-inventory checks. Both suites use the pinned compiler and real runtime;
no substituted dependency or authority owner is involved. The command-level v2
integration above binds this owner to actual corrected pixels. See
`docs/RETAINED_SCENE_CALIBRATION_API.md` for the native ownership contract.

## Localization atlas from adopted cameras (2026-11-02, command integration)

`fss-scene-fuse retained-calibrated-atlas` connects currently adopted FSSCAL01/02
camera geometry to the existing native reconstruction-atlas producer and
FSATLAS1 localization consumer. Static pair and 3–8-camera queries can export
explicitly selected points and actual reference descriptors without an authored
pose rig. The exact adopted-rig and static selection contracts are reused;
moving-feature queries and invalid twin feature ordinals refuse before decoding.
The original calibrated pinhole image profile remains required.

The new strict report and exact-byte manifest retain complete current calibration
and covariance provenance, original camera inputs, source/privacy records, all
native scene alternatives, static eligibility declarations and member bindings.
Absolute camera/landmark error remains unknown. Original source, current privacy
and adoption/withdrawal custody revalidate after construction; the exclusive
deployment owner stays alive through archive, report and stdout publication.
Final independent cost axes include revalidation and final report serialization.
The archive format, existing consumer and nominal atlas command remain unchanged.

Ten new pure production serializer contracts pass, including exact manifest/body
hashes, archive inventory pins, complete diagnostics, final cost accounting,
output bounds and cancellation; their scoped strict Clippy gate also passes.
Five genuine native reconstruction/archive/localization contracts pass again.
An additional actual JPEG oracle executes native decoding, extraction, stereo
and three-camera reconstruction, FSATLAS1 encoding/decoding and localization
from newly generated pixels: both atlases supply 26 matches and recover the
synthetic fresh camera center `[0.5, 0, 0]` within `7.3e-12` source units, with
RMS below `4.9e-12` pixels. These deterministic fixtures qualify the native
computation, not real-world camera accuracy or retained custody.

Ten real command-owner contracts are added for actual retained JPEG/adoption
exports and fresh-image consumption, changed adoption/privacy, corrupt or missing
custody, exact selection pins, temporal refusal, resource limits, cancellation
and deployment ownership through successful/failing stdout. Genuine
`cargo check --locked --offline -p fss-cli --bin fss-scene-fuse --tests` passes
with the pinned compiler and real runtime, including the new command and all
new owner tests. Runtime execution of these owner contracts remains pending.
The offline schema catalog resolves 125 schemas and 1,771 references with zero
errors; the two new schemas pass Draft 2020-12 validation. Six actual native
pair/multi-camera geometry fixtures validate in the manifest, while all three
temporal fixtures correctly refuse its static-only contract. Existing
constitution findings remain unchanged. See
`docs/ADOPTED_RECONSTRUCTION_ATLAS.md` for the complete preview, selection,
export and localization workflow.

## Reconstruction from adopted calibration (2026-11-01, command integration)

`fss-scene-fuse retained-calibrated-match` connects existing FSSCAL01/02 site
calibration and retained adoption to stereo, multi-camera and moving-feature
reconstruction. It accepts the established five retained query schemas and a
strict adopted-rig document. Intrinsics and poses come exclusively from the
exact current calibration; selected source sensors, original camera inputs,
image domains and decoded grids must agree with that authority. The first
profile requires original pinhole images and explicitly refuses nonzero radial
distortion or rectification declarations.

The complete native correspondence graph, fitted points/trajectories, alternatives,
refusals and nominal visibility remain in the report. Calibration identities,
atlas/control/tie provenance, original image modes, all joint camera generations,
current receipts and full conditional camera covariance are retained. Absolute
camera error remains unknown; calibration covariance is never substituted for
physical accuracy or silently folded into the native pixel-noise covariance.
The new report's strict outcome consistently includes nominal occlusion conflicts
across all three modes; existing nominal report contracts remain unchanged.

All source-dependent analysis precedes final original-source/current-privacy and
adoption/withdrawal revalidation. The exclusive deployment owner remains alive
through report file/stdout release. Calibration input bytes, authority-read
reservations, verified authority bytes, original reads and decoder axes are
separately bounded and reported, including final revalidation. A generic FSSCAL
hash algorithm cannot be relabeled as SHA-256 image provenance. Outputs remain
private, create-only and complete; no calibration, world revision, persistent
track, event or effect is activated.

Twenty-three new exact-production contracts execute successfully: thirteen
adopted-rig/query parser tests and ten native geometry/envelope tests. Eight
shared JSON-reader regressions also pass, and the scoped native geometry harness
passes strict Clippy. The parser harness uses unchanged production readers with
only the unrelated adopted-owner extension omitted; it substitutes no custody
or calibration authority. Nine real retained-command contracts are also added,
covering actual JPEG stereo, multi-camera and repeated-exposure geometry, current
adoption/withdrawal, original mode/pins, privacy/corrupt custody, resource and
publication limits, cancellation and the deployment guard through stdout.
Genuine `cargo check --locked --offline -p fss-cli --bin fss-scene-fuse --tests`
passes with the pinned compiler and real runtime, including every new command,
parser and native test. Genuine `cargo check --locked --offline -p fss-reference
--tests` also passes, including all fourteen resolver owner contracts. A missing
JPEG arm in an existing RTSP keepalive fixture was repaired after that broad gate
reported the non-exhaustive match; runtime behavior and gates are unchanged.
The new schemas pass standard Draft 2020-12 validation; the complete offline
catalog resolves 123 schemas and 1,739 references with zero errors. Nine actual
native geometry fixtures (pair/multi/temporal, each clear/occluded/empty) validate
against the strict new geometry schema and its existing diagnostic references.
These are actual native solver/serializer outputs, not fabricated owner reports.
Runtime execution of the nine new command-owner tests remains pending at this checkpoint.
See `docs/ADOPTED_CALIBRATION_RECONSTRUCTION.md` for exact inputs, report
interpretation, limits and operational failures.

## Retained adopted camera geometry (2026-11-01, native integration)

`fss_reference::ingest::scene_calibration` now resolves the existing FSSCAL01/02
records and retained camera adoptions into a sealed owner for scene reconstruction.
It checks exact twin package/source, original camera-input bytes and image mode,
physical sensor, camera handle/name, both calibration generations and the selected
current adoption. Missing, superseded, withdrawn or corrupt authority refuses;
sensor aliases cannot bypass another camera's adoption. The initial profile
requires the original calibrated pinhole image domain.

The owner preserves complete calibration/covariance provenance and revalidates
current adoption/withdrawal custody after analysis. Unrelated ledger descendants
are allowed; changed lineage, divergent prefixes or selected receipts refuse.
Input, complete authority traversal, source reads and final revalidation have
cumulative byte/work limits and cancellation checkpoints. The CLI library's
`SceneRig::from_retained_calibration` derives native camera poses and intrinsics
from this sealed owner while leaving clock/privacy/validity declarations explicit.
Local covariance never becomes a deterministic projection bound or physical
accuracy claim; absolute camera error remains unknown.

Fourteen real deployment owner contracts are added, covering adoption, native
stereo geometry, original image lineage, supersession/withdrawal, corrupt custody,
aliases, hash-algorithm provenance, exact work/read limits and cancellation.
The genuine reference test configuration and scene-fuse production/test
configuration pass with the pinned compiler and real Asupersync. These new
owner tests remain unexecuted at this checkpoint: initial full-codegen and
default metadata attempts exceeded this environment's memory; serializing the
compiler frontend/backend completed the genuine metadata checks. Subsequent
available headroom remained below the measured heavy compiler requirement,
so no doomed full-codegen retry was started. The existing native check script
includes this owner target; no runtime substitute or weakened gate was used.
The retained command integration is described above.
See `docs/RETAINED_SCENE_CALIBRATION_API.md`.

## Retained moving-feature reconstruction (2026-11-01, command integration)

`fss-scene-fuse retained-motion-match` now connects the native temporal feature
associator to authenticated retained JPEG/AVC/HEVC sources. Four through sixteen
original exposures from two through eight fixed cameras produce common-time
3D positions and constant velocities in the imported property twin. This closes
the automatic-correspondence gap between static retained image matching and
moving-scene fusion with manually supplied correspondences. Native direct and
lens-corrected image paths use the existing sealed source/privacy owners.

The strict query binds each exposure's original custody, camera mapping, image
model and clock alignment. Repeated cameras keep fixed sensor/stream, geometry
and image declarations; aliases cannot multiply original exposure support.
Capture hull, interval uncertainty, actual feature inventory and numerical fit
limits are bounded. Source rows map to the exact original exposure rather than
the first observation of a camera. Full descriptor tables, every nearest tie,
incomplete/conflicting components, native motion refusals, all 36 covariance
terms and nominal per-exposure mesh visibility remain in the report. The one
requested scene time is preserved; unsupported components never extrapolate.

Every image plan is admitted before decoding. Complete source-dependent analysis
serialization precedes final original-source/current-privacy revalidation and
the authority-anchor check. Work includes final revalidation, complete reports
are bounded without truncating alternatives, and file output is private and
create-only. Deadline/cancellation checks cover report construction and file
publication. Exit 3 preserves a complete analysis with no fit or unresolved
nontrivial components. No persistent track, calibration or landmark is activated.

**59 exact-production parser/image/binding tests pass**, including 14 new
temporal contracts and a six-exposure, two-moving-point native reconstruction
with unchanged geometry under source/query permutations. **5 exact-production
renderer tests pass**, covering all component/descriptor states, complete maximum
inventories, high-epoch times, covariance, byte/work limits and cancellation.
Both scoped harnesses pass strict Clippy. Nine emitted production geometry
fixtures validate against the new standard Draft 2020-12 schema; the catalog
resolves 121 schemas and 1,585 references with zero errors.

An independent genuine native JPEG decode/extract/associate/render execution
recovers 26 stationary depth-10 trajectories across four original-grid exposures
and 16 with the repeated left camera cropped and the right camera direct. Maximum
depth error is below 3e-13 and absolute velocity components below 1.3e-13 in these
synthetic fixtures. Their 12/32 unresolved components and all 6,144 Cartesian
descriptor rows remain explicit. This is pure native pipeline execution, not
execution of the retained deployment owner or physical field qualification.

Eight real retained-command owner tests cover original custody, exact
exposure mapping, native image correction, permutations, current privacy,
corrupt/missing sources, admission/work/cancellation/output limits and private
publication. Subsequent [hosted execution of exact commit 03d1b97](https://github.com/Dicklesworthstone/franken_surveillance_system/actions/runs/41319017296/job/124892258104)
compiled the real source-owner runtime and passed **all 177 scene-fuse tests**,
including **all eight temporal owner tests and all ten atlas owner tests**.
The overall workflow failed in other ONVIF/agent-learning/policy checks; this
focused execution does not establish whole-workspace or release qualification.
No runtime substitute or weakened gate was used. See
`docs/RETAINED_TEMPORAL_MATCHING.md` for input/report fields and operational limits.

## Native temporal feature association (2026-11-01, moving-scene bridge)

`fss_twin::temporal_feature_association` now automatically connects native image
features across repeated camera exposures and feeds complete supported groups
to the existing joint 3D position/velocity solver. Four through sixteen original
exposures, two through eight fixed logical cameras and at most 256 actual selected
features produce a complete bounded descriptor graph. Static epipolar screening
is not applied to staggered moving observations. Every Cartesian descriptor row,
nearest alternative, selected link and unresolved component remains available.

Repeated cameras retain their fixed calibration/mode and original exposures.
Direct support from every member pair and one feature per exposure are required;
open chains and conflicting cycles never become transitive identity assertions.
Each successful fit uses every observation, the exact global requested scene time
and the original capture-time midpoints; unsupported reference times refuse instead
of silently clamping or extrapolating. Full capture intervals, source masks,
camera/map/clock assumptions, all 6x6 covariance terms and nominal occlusion
conflicts remain explicit. No persistent track, static landmark or calibration
is activated. See `docs/TEMPORAL_FEATURE_ASSOCIATION.md`.

**22 new native tests execute successfully**: 17 source/graph/admission/resource
contracts and 5 independent reconstruction pipelines. Native grayscale feature
extraction across four staggered exposures reconstructs depth 10 and velocity
[1, 0.5, 0], while the stationary epipolar matcher rejects those moving pairs.
Independent crossing trajectories, descriptor aliases, incompatible acceleration,
exact times near u64::MAX, full covariance propagation, permutations, all bounded
inventories, budget-minus-one and terminal cancellation pass. Strict Clippy for
the library and both new test targets also passes. These are synthetic contract
results, not physical field accuracy, identity confirmation or release authority.

The direct retained-perception check now executes the actual scene-fuse test
binary after retained localization. Two missing imports in an existing RTSP test
module, observed as compiler errors in hosted checks, are repaired without runtime
behavior changes. Existing qualification lanes and release authority are unchanged.

## Retained reconstruction atlas export (2026-11-01, command integration)

`fss-scene-fuse retained-atlas` now reconstructs an existing exact retained pair
or multi-camera v1/v2 query and exports explicitly selected points/descriptors
as the unchanged FSATLAS1 format. The existing `fss-file localize` consumer
accepts the resulting archive and report-provided package/provenance pins.
The selection pins the entire original association and requires distinct
landmark/physical-group IDs, existing twin feature ordinals and enduring-static
support. It cannot override coordinates, descriptors, source facts or error bounds.

Every original source, including unused views, remains in the complete manifest
along with original/rectified image lineage, camera/clock/privacy declarations,
all native pair/component alternatives and the producer admission receipt.
Exact source-record bytes are hashed independently. The manifest includes the
semantic atlas, excludes the final package hash, and is itself pinned by the
archive. The final report embeds the exact manifest UTF-8 string plus archive
and report-body identities, avoiding recanonicalization and circular hashing.
A dedicated bounded report reader handles that long string without changing
ordinary intent or supervisor-report limits.

Complete geometry, manifest and archive serialization precedes final original
source/current-privacy revalidation. Analysis failures create no atlas/report.
Output is private and create-only; archive synchronization precedes report
publication. Cancellation is checked after the archive commit and before stdout.
Publication I/O failures can leave newly created files for explicit inspection.
No calibration or canonical world revision is activated, and unknown absolute
landmark error remains separate from conditional pixel covariance.

**45 exact-source adapter/image tests pass**, including 12 new selection,
dispatch and actual binding contracts. **8 strict JSON reader tests pass**,
including 3 new report-capacity/identity tests. **4 actual production atlas
serializer tests pass**, covering all six eligibility dispositions, complete
alternatives, unused views, source/receipt identities, exact output/work bounds
and initial/terminal cancellation. Eight emitted receipt/geometry fixtures and
their actual selection rows pass standard Draft 2020-12 validation. The catalog
resolves 119 schemas and 1,521 references with zero errors. Strict adapter/reader
Clippy passes. The separate renderer harness's strict lint check reports two
existing unchanged helper warnings; it reports none in the new renderer/tests.

Ten real retained CLI tests are added for stereo and three-camera export,
archive/provenance roundtrip, v2 cropping, source corruption, current privacy,
preflight, resource/cancellation refusal and private/exclusive publication.
At initial publication, these owner tests and the current CLI had not completed
genuine typechecking or execution because shared memory pressure killed the
local reference build and ordinary disk capacity was exhausted. Subsequent
[hosted checks of exact commit 6a85bb0](https://github.com/Dicklesworthstone/franken_surveillance_system/actions/runs/41279511798/job/124770256145)
**compiled the production scene-fuse binary** and executed all **33 retained
localization owner tests**, including the 12 rectified-feature contracts, plus
the existing retained-localization CLI integration test. Those jobs did not run
the scene-fuse test binary, so the ten atlas owner tests remain unexecuted at
this checkpoint. The overall hosted workflow failed on other test/qualification
issues and is not release authority. No runtime substitute or weakened gate was
used. See `docs/RECONSTRUCTED_LOCALIZATION_ATLAS.md` for selection/report fields,
consumer handoff and publication recovery.

## Native reconstructed localization atlas (2026-11-01, producer/consumer bridge)

`fss-twin::reconstruction_atlas` now turns actual native pair or multi-camera
reconstruction into the existing `LocalizationAtlas` and `FSATLAS1` archive
contract. This closes the missing native producer between reconstructed image
features and image-to-map camera registration; the existing localizer consumes
its output unchanged.

The bounded producer requires the exact entire association, complete original
source-record pins and explicit per-point landmark/physical-group/twin-feature/
enduring-static declarations. It copies actual solved positions and native
descriptors, retains every member-view binding and complete participating frames,
and preserves all unused sources and candidate dispositions in its receipt.
Unknown, refused, unresolved, aliased or nominally occluded selections fail
atomically. A capture-window stationarity assertion does not establish enduring
landmark eligibility. Conditional pixel covariance remains diagnostic; absolute
landmark error is always unknown, including when the twin has a declared map
error. No calibration, source-access authority or physical identity is activated.

**21 new native tests execute successfully:** 16 admission/lineage/ordering/
work/cancellation contracts and 5 independent reconstruction/archive/localization
contracts. Both pair and three-camera cases reconstruct twelve independently
authored nonplanar points, round-trip the real archive and recover a fresh
rotated/translated camera within the explicit 1e-7 center/reprojection fixture
tolerance. A separate real masked-grayscale pipeline executes extraction,
stereo/multi-view reconstruction, archival and fresh-image localization; it
recovers the expected depth-10 plane and camera center [0.5, 0, 0] while preserving
planar alternatives. Replay-exposure laundering and descriptor-alias support
controls pass. All 59 existing library tests and strict Clippy for the library
and both new targets also pass. These are synthetic contract results, not field
accuracy or production qualification.

The pure API performs no source reopening or publication. Retained integration
must bind complete original source/rig/image/clock records and revalidate custody
and current privacy after serialization. `docs/RECONSTRUCTED_ATLAS_API.md`
documents this ownership boundary, unknown-error semantics and archive handoff.
The native API is compiled and executed; the earlier resource limitation for
current retained-owner/CLI integration checks remains separate. Broad FSS-097
and geometry qualification remain open.

## Retained scene matching with lens correction (2026-11-01, command integration)

`fss-scene-fuse retained-match` and `retained-multimatch` now accept exact v2
queries that explicitly select direct pinhole input or native lens correction
per retained camera. Brown–Conrady, central fisheye and pinhole crop/resize use
the sealed rectified-feature owner below. Mixed corrected/direct cameras are
supported. The source grid and lens/range declaration come from the query; the
target pinhole intrinsics come only from the pinned rig. The native plan computes
the actual corrected image domain. All selected lens plans are admitted before
any native source decode can publish a JPEG derivative. Existing v1 wire fields,
direct feature identities and successful report shapes remain unchanged.

V2 reports preserve original retained capsule, decoder, native dimensions and
pixel identities and add separate corrected-image lineage. Each view exposes
its actual output grid, full model, sampling-map digest, propagated mask and
complete mapping/privacy accounting. Original exposure remains unchanged.
Current privacy is applied to positive-weight source interpolation taps and the
full corrected descriptor footprint; complete original custody/current privacy
is revalidated before releasing the analysis. Compilation, resampling and report
work share the existing cumulative geometry allowance. All maps are released
after extraction. Output-pixel noise and omitted interpolation/lens/camera error
remain explicit assumptions rather than calibrated accuracy claims.

**33 exact-source native adapter/report tests execute successfully:** 18 existing
pair/multi-camera cases, 12 new v2 declaration/model/receipt-binding cases and
3 production image-report cases. Strict scoped Clippy passes. Actual direct,
pinhole-corrected, Brown and fisheye image-processing outputs each pass standard
Draft 2020-12 validation against both v2 report schemas. The complete schema
catalog resolves 116 schemas and 1,439 references with zero errors.

Separate original-JPEG native geometry controls execute decoding, rectification,
extraction, matching and geometry reporting: two corrected sources recover
24 stereo points at depth 10; mixed corrected/direct sources recover 16; a
three-camera scene with only its third camera corrected recovers 13 complete
triples and 14 pairs, with no unresolved components. These zero-distortion crop
controls have maximum depth error below 2e-14. The independently rendered
nonzero-lens controls and their looser integer-feature tolerance are described
in the native section below; these fixture results do not establish field accuracy.

Five new real pair-command tests and two multi-camera command tests cover source
composition, corrected/native identity separation, current privacy, later-view
lens preflight, source-grid mismatch, cancellation and work/output limits.
**The current new reference/CLI integration has not completed genuine metadata
checking or runtime execution:** the updated reference metadata build was killed
by shared memory pressure before owner tests, so a dependent CLI build was not
repeated. Earlier dated typecheck results below cover their earlier revisions,
not these new owner or command changes. No substitute runtime or weakened gate
was used. `docs/RETAINED_LENS_MATCHING.md` documents exact v2 declarations,
resource limits and remaining calibration/motion boundaries. Aggregate FSS-097
and FSS-099 qualification remains open.

## Retained raw-lens feature extraction (2026-11-01, native composition)

The sealed retained feature owner now exposes
`extract_recorded_rectified_features` alongside the unchanged direct-pinhole
entry point. A caller compiles an exact native `RectificationPlan`, then the
owner authenticates retained JPEG/AVC/HEVC, applies the current source privacy
mask, corrects lens/crop/resize geometry and extracts actual target-grid features.
The small native `extract_raw_features` composition is independently executable.
Both entry points return the same sealed source owner and require final original
custody/current-privacy revalidation before downstream release.

Source luma/dimensions/native decoder receipts retain their original meaning.
Corrected pixel/domain/dimensions/mask identities and complete native mapping
receipts are separate. Original exposure is preserved. Brown–Conrady, central
fisheye, explicit pinhole crop/resize and declared full/video luma transfer reuse
the existing native rectifier. Every positive-weight source interpolation tap
must be allowed before the full descriptor-footprint check. Folded or unsupported
models refuse. No lens estimation, measured calibration or effect activation is
implied. Direct feature v1 digest/work behavior and existing localization receipt
encoding remain unchanged; corrected features have a separate versioned identity.

**61 native tests execute successfully:** 8 new rectified-feature contracts plus
13 rectification, 6 rectified-localization, 17 pair-association and 17 multi-camera
association regressions. Independently rendered Brown, fisheye and mixed-lens
images each recover at least 12 stereo and 8 three-view points on a known z=10
plane within the explicit integer-feature/resampling fixture tolerance. Exact
crop/resize feature equality, source-mask noninterference, full footprint privacy,
exposure/domain binding and early/late resource cancellation also pass. Strict
scoped native Clippy passes.

Twelve new real retained-source owner tests cover JPEG/AVC/HEVC lineage, cropping,
replay, later JPEG publications, raw/native custody corruption, privacy withdrawal,
invalid modes, work/source limits, cancellation and frozen direct-v1 compatibility.
The new genuine pinned Cargo check was SIGKILLed while compiling reference-library
metadata under shared memory pressure, before reaching these test bodies. Thus
current owner metadata/typechecking and runtime execution remain unverified;
the executed native tests above do not substitute for those integration checks.
Cleanup of an obsolete task-owned build cache recovered disk space, but measured
reclaimable-adjusted memory headroom remained below the retry threshold.
`docs/RETAINED_FEATURE_EXTRACTION.md` documents the public
API, complete source/derived distinction and independent resource axes. This
advances the imaging-model contract; broader calibration and association gates
remain open.

## Joint reconstruction across retained cameras (2026-10-31, static-feature integration)

`fss-scene-fuse retained-multimatch` now connects **3–8 authenticated retained
JPEG/AVC/HEVC views** to a complete native correspondence graph and joint static
point reconstruction. Each original source uses the sealed feature owner and
strict source/rig/image/clock/privacy contract introduced by `retained-match`.
The shared parser preserves the pair interface. Actual selected features are
bounded to 128 per view and 256 total before complete pair expansion; excess
inventory refuses without hidden truncation.

Every camera pair retains all descriptor and epipolar decisions, feature outcomes,
point estimates and refusals. Connected selected links become explicit components.
A joint solve requires one feature per camera, complete direct support between
every pair of members and all participating views with zero outlier removal.
Repeated-camera conflicts and incomplete cycles preserve the entire component
without greedy reassignment. A third view can resolve weak pair geometry while
the original pair refusal remains visible. Unmatched singleton features remain
diagnostics. Components can use only two views; the report names their actual
support rather than crediting every selected camera.

Full scene and subset capture hulls remain intact. Original requested scene time
and the time clamped into each subset hull are explicit and evidence-bound under
the declared static-scene assumption. No clock synchronization or motion is
inferred. The complete source-dependent analysis is serialized before all owners
revalidate original custody and current privacy. Entry/final anchors distinguish
ordinary JPEG publications. The report includes every source capsule/native
receipt, current masks, all alternatives and final resource counters. No camera
calibration, physical identity, world revision, event or effect is activated.

Native association passes **17 new and 17 existing pair contracts**. Coverage
includes independent 3/4/8-camera coordinates, actual extracted image crops,
conflicting/incomplete cycles, joint inconsistency despite pair solutions,
third-view recovery, exact maximum inventory, empty-view validation, staggered
times near u64 limits, budget/cancellation and evidence sensitivity. The shared
retained binding passes **18 executed tests**: 11 unchanged pair and 7 new
multi-camera cases. The new renderer passes **11 executed tests**, preserving
all 28,672 pair decisions and 1,792 pair-specific feature outcomes at the
maximum inventory. Strict scoped native/parser/renderer Clippy passes; scratch
harness exclusions apply only to previously existing unrelated helper warnings.

An original synthetic three-camera JPEG oracle executed native decoding,
feature extraction, association and reporting: **26 three-camera points and
6 two-camera points**, all at independently specified depth 10, with 6 unmatched
features. Its third source explicitly models a different camera center and
principal point over the authored plane; it makes no physical-independence claim.
Ten actual production geometry reports, including conflict/refusal/empty/time
and maximum-inventory cases, pass standard Draft 2020-12 JSON Schema validation.
The complete catalog resolves **112 schemas and 1,142 references** without errors.

The production scene/file commands and complete CLI test configuration pass
genuine pinned, locked/offline Cargo check, including **eight new real retained
owner tests** for source pins/custody, privacy, permutation, complete timing,
budgets/cancellation and private exclusive output. These owner tests are
typechecked, **not runtime-executed**: the earlier genuine Asupersync object
build exceeded the shared memory ceiling, and no substitute runtime or repeated
object attempt was used. See `docs/RETAINED_MULTICAMERA_MATCHING.md` for exact
inputs, component outcomes, 32 MiB complete output and cumulative resource bounds.
Field association quality, moving-object identity and aggregate FSS-099
qualification remain open.

## Automatic matching of retained native camera frames (2026-10-31, integration)

`fss-scene-fuse retained-match` now connects authenticated retained JPEG, AVC
and HEVC frames to automatic masked native feature extraction and existing
cross-camera static-point reconstruction. It closes the gap between local-JPEG
matching and retained fusion that still required supplied pixel correspondences.
No exported frame or detector package is required. The existing `fss-file decode`
output now exposes exact capsule/source/sensor/stream selection pins for this path.

The strict query pins original import/capsule/encoded bytes/sensor/stream and
native coding-segment selection. All pins are checked before decoding. Complete
video ranges are bounded to 64 segments; a later malformed or skipped selected
picture cannot produce a partial successful result. The sealed native feature
owner reuses the existing decoders and derives dimensions, exposure, source
capture interval and current privacy from retained custody. Full descriptor
footprints must be allowed; the query cannot substitute pixels, timestamps,
dimensions or masks. Camera/source mapping, an undistorted pinhole image domain,
additive interval clock alignment and stationary common features remain explicit
assumptions. Distinct retained sensor IDs do not independently certify a physical
camera placement.

The complete report preserves every candidate pair and selected feature, source
capsule and native decoder receipt, successful 3D estimate and geometric refusal.
Source owners revalidate original ranges and current privacy after analysis;
JPEG also reopens its exact retained pixels/receipt without regenerating damaged
custody. Ordinary JPEG derivative publication can advance the ledger, so entry
and final anchors remain separate and the second valid decode does not stale
the first source. No event, identity, camera calibration or world revision is
activated. Shared original-read accounting includes final validation and original
HTTP/RTSP provenance. JPEG work, video byte/luma admission and geometry work are
separate bounded axes, with final costs in the report.

The exact-source pure parser/binding suite passes **11 tests**, including full
interval/offset propagation, source/camera/privacy/clock mismatch refusals and
native geometry recovering an independent expected depth of 5. The existing
matching parser/pipeline/report harness passes its **16 production tests** plus
one fixture emitter; all five original emitted report hashes remain unchanged
after sharing the complete pair/feature/hypothesis serializer. Seven genuine
reference-owner tests and nine real CLI-owner tests cover source removal,
JPEG/AVC/HEVC custody, privacy withdrawal, later decode publications, corruption,
budgets/cancellation and private exclusive output. The seven reference tests,
production scene/file commands and all current CLI test configurations pass
genuine pinned Cargo check. Runtime owner tests have not executed: the prior
Asupersync object build hit the shared 8 GiB ceiling, and no substitute runtime
or repeated object-build attempt was used. The 110-schema catalog resolves all
1,006 references without errors.

See `docs/RETAINED_SCENE_MATCHING.md` for source discovery, exact input examples,
limits, original/declared timing and report interpretation. This implements a
bounded static-feature portion of FSS-099; field association quality, moving
object identity and aggregate qualification remain open.

## Native raw DFL detector-head conversion (2026-10-31, detector compatibility)

`fss-infer import-onnx` recipe version 3 now converts an explicitly declared
static anchor-free DFL distance head into decoded pixel-corner boxes. This
closes a detector-package gap that previously required predecoded coordinates.
The new output uses the existing package detector's source projection, privacy,
score/objectness interpretation, candidate bounds and NMS. The original raw
output, unrelated source outputs, source weights and complete ONNX bytes remain
retained; no foreign inference runtime, new operator or FMPK wire format appears.

The profile requires batch one, explicit rows/channels layout, 2–32 bins per
left/top/right/bottom side, and 1–8 ordered unique feature strides. Exact grid
rows derive from the declared divisible image dimensions, with fixed half-cell
centers. Native Softmax and ascending-bin MatMul compute expected distances;
F32 multiplication by stride precedes pixel-center subtraction/addition. Scores
are copied unchanged and sigmoid is not silently applied twice. The converted
output has a new explicit name, rows layout and pixel-corner semantics. Invalid
shapes, names, grid counts, vocabulary or unsupported conventions refuse.

The original import quotas continue to cover all added work, nodes, tensors,
parameters and retained compile-time controls, including preceding normalization.
Rows are bounded to 32,768 and the explicit head allowance. The decoder adds
13 native nodes, or 14 for channel-layout input, and three parameter arrays
containing exactly `4 * (3 * rows + bins)` bytes. Cancellation cannot yield a
partially converted graph. V1/v2 recipes retain their original semantics.

The complete model regression passed **253 tests**. The focused DFL target
passed **14 tests**, including 12 independent new numerical/artifact/resource
contracts and two included scalar-executor smoke tests. Final-source focused
tests and strict scoped Clippy passed after the name-length preflight adjustment.
Independent F64 oracles cover uniform, asymmetric and extreme logits, both
layouts, rectangular multilevel grids, unsorted stride order, maximum score
fields, exact raw/source/score preservation and actual graph/Safetensors reload.
The original 1,900-byte RGB-dependent raw-head fixture also has real package
projection/privacy/NMS tests; the seven-test reference target passes genuine
Cargo typechecking. Production inference and the complete CLI test configurations
also pass genuine Cargo check against the pinned runtime. The 108-schema
catalog resolves all 893 references without errors.

The matching, retained-fusion and ONNX package command tests remain separately
tracked from native numeric execution. A single serialized runtime object build
was killed by SIGKILL while compiling genuine Asupersync at the shared 8 GiB
memory ceiling; no command tests executed in that attempt. The full production
and CLI test configurations do typecheck against the real pinned runtime.
See `docs/ONNX_PACKAGE_IMPORT.md` for the exact recipe and arithmetic boundary.

## Automatic native JPEG correspondences and 3D scene points (2026-10-31, integration)

`fss-scene-fuse match` now connects two exact local JPEG sources to native masked
FAST/BRIEF extraction, automatic symmetric descriptor association, nominal
bidirectional epipolar gates and existing twin-based static-point fusion. It
removes the need to supply individual pixel correspondences for this profile.
The complete inventory includes every Cartesian pair and selected feature,
all equal nearest alternatives, native 3D estimates and geometric refusals.
Appearance ambiguity is evaluated before geometry, and a missing runner-up or
tied best descriptor cannot become a unique match by discarding competitors.

The strict query binds original JPEG bytes, exact rig, image-domain mapping,
explicit full-pixel or pinned exclusion-mask policy, shared clock/privacy and
complete capture intervals. Full 33×33 descriptor footprints must be allowed.
Decoded grids must match the authored nominal undistorted rig. Stationary common
features, camera placement, capture-clock alignment and physical mapping remain
explicit assumptions; local byte verification does not claim retained custody
or physical identity. Unknown calibration error and mesh occlusion conflicts
remain visible beside conditional pixel-noise covariance.

Both baseline and progressive JPEG use the existing native decoder. One bounded
work allowance and borrowed cancellation/deadline probe cover decoding, feature
extraction, geometry and complete-report construction. The match-specific default
is 2 billion units and maximum 5 billion: paired fully allowed 1080p feature detection
alone needs over 1.27 billion. Previous supplied-point fusion limits stay unchanged.
At most 128 features/view produce 16,384 pair rows; the complete report stays within
8 MiB or refuses without trimming rows. Existing outputs are refused, new reports
are private, and stdout/file bytes agree. No scene activation or effect occurs.

The native kernel passes **17 actual Cargo tests** and strict scoped Clippy.
The exact production parser/JPEG-pipeline/report source passes **16 tests**, and
**three** decoder-probe contracts pass. Original separately encoded JPEG crops
recover the independent expected depth 10 without manual correspondences. Five
actual emitted query/report profiles cover complete/empty/geometry-refused/
epipolar-unobservable/maximum-inventory outcomes; the maximum 128/view example
retains 16,384 pairs and 112 points in a 3,783,946-byte complete report. Every profile
passes a labeled local structural comparison to the schemas; no independent
JSON Schema standards validator was available. The 107-schema catalog resolves
all 880 references without errors.

The genuine production scene and inference commands and all current CLI test
configurations pass Cargo check against the pinned Asupersync runtime; the
previous retained-fusion custody tests now typecheck too. Actual command-owner
execution remains unverified: the runtime object build was killed at the shared
8 GiB memory ceiling before executing tests.
This is a bounded static-feature slice of FSS-099, not field association-quality
qualification or closure of the broader cross-camera association bead.
See `docs/SCENE_FEATURE_MATCHING.md` for exact semantics and an example query.

## Explicit detector channel order and normalization (2026-10-31, native provisioning)

ONNX RGB package recipes now have an explicit version2 for models requiring BGR
input or channel-specific mean/standard-deviation normalization. Native image
masking, resizing and optional unit scaling still run first. The converter then
freezes the declared channel reorder and separate F32 `(x - mean) / std` operations
into the immutable graph through existing Slice/Concat/Sub/Div operators. Means
and divisors are in model-input channel order. No external inference runtime or
new operator encoding is introduced; original source bytes, parameters and output
names remain available for provenance. Version1 stays strict and unchanged.

Finite-value and full RGB-range checks reject invalid or overflowing transforms.
Generated nodes, tensors and parameters share the original import ceilings,
including consumed compile-time controls. Every source branch consuming the image
is rewired; a directly exported image input refuses rather than aliasing names.
The privacy mask is applied before normalization, including nonzero normalized
masked values. Decoder head interpretation and class labels remain explicit.

The complete native model suite passed **239 tests**. Its new focused target
passed **12 tests**, covering independent RGB/BGR and raw/unit pixel oracles,
nonzero detector-head values, resize, canonical graph/Safetensors reload, source
provenance, exact F32 division order, name collisions, quota exhaustion and
cancellation. Strict scoped Clippy passed. The real package integration test target also
passed Cargo check against the pinned runtime. Command and package execution
remain unverified after a serialized Asupersync object build was killed at the
shared 8 GiB memory ceiling; the additional integration tests are present.
See `docs/ONNX_PACKAGE_IMPORT.md` for recipe versions and conversion examples.

## Retained native detections in the property scene (2026-10-31, integration)

`fss-scene-fuse retained-fuse` connects actual retained package detections and
native tracks to the existing property twin, camera rig and multi-view solvers.
It reconstructs static points, points with supplied velocity, or position and
constant velocity inferred from staggered observations. The strict selection
names exact native track/segment/detector-row/capsule identities; feature
rectangles must remain inside their actual source detector bounds.

The source owner authenticates complete retained custody and current privacy.
Source-derived sensor identity, image dimensions, model comparison generation
and full conservative capture intervals cannot be replaced by query fields.
Explicit source-to-rig, undistorted-image, additive-clock and common-feature
declarations remain assumptions. One physical source cannot masquerade as
multiple scene cameras. Query-local aliases preserve original full identities
without truncating content digests into synthetic persistent identities.

The complete bounded report retains every original selected observation, full
authority anchor, exact declarations, native geometric results and individual
refusals. The sealed source owner revalidates all retained source bytes and
privacy after geometry and report construction, before any report is released.
A borrowed cancellation/deadline probe now reaches every geometry work charge
without a detached timer. No event, calibration certificate or effect is activated.

An exact-source native harness passed **14 tests**: eleven adapter/geometry
contracts and three cancellation/Send+Sync contracts. It reconstructs a known
point from three cameras and position/velocity from six staggered observations,
and covers pins, image bounds, full timing uncertainty, source-camera consistency,
visibility refusals, deterministic aliases and assumption-sensitive evidence.
The complete current-source Cargo geometry/fusion suites passed **201 tests**;
all **23** parser/rig/adapter tests also passed in the exact-source harness.
The seven real-custody CLI tests now typecheck against genuine pinned
Asupersync metadata, together with the full current CLI test configuration.
Earlier metadata builds were killed under shared host pressure; a later
serialized metadata build succeeded. A later object build was killed at the
shared 8 GiB memory ceiling, so command execution remains unverified. The pure
harness does not substitute for deployment recovery,
custody or output tests.
The 104-schema catalog resolves all 801 references without errors; the broader
constitution scan retains 43 existing findings and none for this feature.
See `docs/RETAINED_SCENE_FUSION.md` for the command, schema and validation boundary.

## ONNX average pooling through native execution (2026-10-31, native model import)

The opset-13 importer now admits static F32 `AveragePool-11` and
`GlobalAveragePool-1` through the existing native graph executor. Two-dimensional
AveragePool supports positive kernels/strides, explicit bounded padding and both
padding divisor rules. GlobalAveragePool preserves output rank for ranks three
through eight. Unsupported automatic padding, ceiling mode, dilation and dynamic
shapes refuse explicitly.

The lowering uses depthwise Conv2d with exact one weights followed by Div with
exact integer counts, preserving native row-major F32 accumulation before the
mean. It avoids reciprocal-weight rounding changes and introduces no new operator
IDs, graph encoding, runtime dependency or execution backend. Generated tensors,
parameters and nodes are admitted against cumulative limits before allocation;
cancellation reaches generated-value construction and ordinary graph admission.

The complete `fss-model-ir` suite passed **227 tests**, including **12** new
pooling execution/artifact tests. The numeric checks use an independent coordinate
oracle across 84 pooling profiles, rank-three-through-eight global pooling and
subnormal/overflow/reduction-order cases. An immutable 830-byte synthetic Conv →
AveragePool → GlobalAveragePool → Flatten → Gemm → Sigmoid fixture reproduces
its output after canonical graph/Safetensors export and reload. Existing operator
ID, graph-byte and other importer regressions passed. This qualifies bounded
import and native execution, not trained detector quality or universal ONNX support.
See `docs/onnx_import.md` for the exact admitted schema and numeric contract.

## Unfused ONNX inference BatchNormalization (2026-10-31, native model import)

The opset-13 importer now accepts the one-output inference form of
BatchNormalization-9 with static F32 data and immutable channel parameters.
This closes a concrete import gap for convolutional backbones and detector
exports that retain their normalization nodes. The lowering uses the existing
native Sub, Div, Mul and Add operators in declared F32 order; only the constant
`sqrt(variance + epsilon)` denominator is evaluated at import. Immutable channel
views avoid extra runtime reshapes or spatial weight replication. No foreign
runtime, new operator ID or canonical graph byte format is introduced.

Ranks one through eight, shared initializer/Constant parameters, source-output
preservation and channel-specific broadcasting are admitted under the existing
cumulative tensor, parameter, node and work quotas. Training, dynamic statistics,
unsupported attributes, nonfinite values and invalid denominators refuse.
Cancellation reaches every channel calculation and ordinary graph admission.

The complete `fss-model-ir` suite passed **215 tests**, including the new native
execution/artifact target's **10 tests** and its 66 numeric profiles. The retained
857-byte synthetic Conv → BatchNormalization → detector-head fixture matches
independent formulas before and after actual canonical graph/Safetensors reload.
Strict targeted Clippy and changed-file formatting passed. Existing operator-ID
and legacy graph-byte regressions also passed. This qualifies the import/execution
seam, not trained detector accuracy or the full asynchronous package/CLI matrix.
See `docs/onnx_import.md` for the exact admitted schema and numeric contract.

## Live native RTSP/JPEG reception and image output (2026-10-31, reference)

The JPEG lane now composes the existing RTSP session, Digest authentication,
exact TCP framing and native socket owner with the new RTP/JPEG receiver and
actual native luma/RGB decoder. Negotiation preserves the selected media ordinal,
URI subtree, CSeq, Session, channels and expected SSRC. Static payload 26 may omit
rtpmap; dynamic payloads require an exact JPEG/90000 offer. Conflicting mappings,
unsupported selected parameters and ambiguous selection refuse.

`LiveJpegConnection` owns one explicitly authorized, caller-resolved TCP route.
Every operation probes live authority and independent transport/protocol/media
bounds. Original accepted TCP chunks transfer before interpreted events; original
RTP/RTCP frames remain available through failures, reordering and cancellation.
Those frames fit the existing `DatagramArchive::prepare_frame` publication path
without a JPEG-specific archive format. Complete reconstructed images pass through
the actual digest-checking, cancellable native pixel decoder. A decode refusal
returns the intact reconstruction and source maps without partial pixels.

The focused exact-production-source target passed **67 native tests**: ten new
JPEG protocol/pixel contracts, five new real TCP contracts, six existing ONVIF
metadata-selection cases and 46 existing authentication, AVC/HEVC session, SDP
and native TCP cases. Real loopback checks exercise one-byte/17-byte/4096-byte
delivery, partial writes, original-wire ordering, Digest challenge and unsent-request
ownership on queue refusal, complete pixels, actual socket EOF and exactly one
terminal retirement. Final scoped Clippy passed with only the independently
identified unchanged `message.rs` counter-loop lint isolated; all new code remained
subject to fatal warnings, with no source/configuration allowance added.

`fss-capture-rtsp jpeg` now supplies one bounded native connection, original
RTP/RTCP publication before further media progress, complete native luma
validation, and exact cold replay. Frame provenance binds actual source packets
and earlier cached quantizers. Capture time stays unknown; saved-prefix
exhaustion never invents EOF.

Production and test targets typecheck against genuine runtime/storage. The earlier
67 protocol tests ran before these additions; the new custody, replay and
CLI/runtime tests have not executed because shared host capacity blocked native
code generation. No dependency or qualification gate was replaced. Physical-camera
and full release qualification remain open.
See `docs/rtsp_jpeg_capture_cli.md` and `docs/jpeg_datagram_reconstruction.md`.

## Handoffs from authenticated retained package tracks (2026-10-31, integration)

`fss-scene-fuse retained-handoffs` now joins existing retained detector custody,
native tracking and the conditional anonymous continuity planner. An exact
selection names at most 32 tracks across four report/label/tracker recipes.
The source owner reconstructs actual native assignments and verifies retained
records, reports, manifests, capsules, original source bytes and current privacy.
Camera generations and model comparison keys come from those source facts;
the input cannot inject replacement sensors, detections or capture endpoints.

Every assigned observation remains present with its original signed 128-bit
capture interval, clock basis, score bits, source-grid bounds, inference/head
identities and confirmation state. First/last actual observations supply track
endpoints in native display order. Declared clock offsets use conservative
checked interval addition and cannot upgrade an estimated clock. Calibration,
common-clock identity, transit and costs remain explicit assumptions.

The command binds the complete current authority anchor and every retained
source binding around the unchanged complete planner report. Duplicate native
aliases, reused assigned observations, incompatible generations, missing or
damaged custody and privacy withdrawal refuse rather than omitting evidence.
The sealed owner reopens the selected analyses before release and compares
the full projection, anchor, root and principal. One shared 4 GiB original-byte
allowance spans all recipes, clones and revalidations, including original
HTTP/RTSP provenance reads. Cancellation, arithmetic and complete-output bounds
remain explicit. Existing deployment startup retains its normal recovery behavior;
the handoff operation creates no identity, event or effect authority.

The exact production contract, parser, planner adapter and renderer passed
**13 native tests**; all **12 existing handoff-adapter tests** passed again.
The emitted 15,858-byte typed-fixture report passed the scoped instance checker,
and 16 invalid mutations refused. Four schemas resolve 168 references with no
findings under the repository's offline validator. Scoped Clippy passed with
only the four independently established pre-existing graph lint categories
isolated; no source or configuration allowance was added.

Six real retained-owner integration cases and five command/context cases were
added and independently source-reviewed, but **have not executed**: the full
asynchronous reference build still exceeds this shared host's memory allowance.
The native transform fixture does not establish authenticated I/O execution,
trained-detector quality, physical identity accuracy or release qualification.
See `docs/RETAINED_HANDOFFS.md` for the executable command, exact source contract,
assumptions and these verification boundaries.

## Native RTP/JPEG reconstruction and pixels (2026-10-31, reference)

The first-party packet owner now reconstructs complete RFC 2435 baseline JPEG
images from ordered RTP, including 4:2:2/4:2:0 sampling, restart intervals,
computed quality tables, immutable cached Q=128..254 tables and fresh Q=255
tables. It composes with the existing sequence/reorder owner and preserves the
original datagram, exact copied image spans, interpreted header dependencies
and generated JPEG ranges. Reused tables keep their original packet provenance.

Bounds cover derived image bytes, fragments, cache entries, dimensions and an
unrenewable pending-image lifetime. Gaps, malformed offsets, parameter drift,
expiration, cancellation and end of input retire incomplete images without
publishing a prefix. Transport completion is separate from entropy validity:
the actual native JPEG decoder must validate the reconstructed image before
releasing luma or RGB. No foreign production dependency or new runtime is added.

The focused native verification passed **45 tests**: 20 packet contracts,
eight new actual RTP/JPEG pixel cases and 17 existing baseline JPEG cases. The
final 28 new cases passed again after completing output ownership. Six retained
synthetic images cover both sampling layouts, extreme quantizers, restart
markers and edge blocks; native luma agrees with independent retained FFmpeg
6.1.1 reference output within the existing one-sample tolerance, and native
luma/RGB agree with native decode of the original JPEG. Scoped Clippy passed
with only the independently identified existing `result_large_err` category
isolated; no allowance was added to repository configuration or source.

This checkpoint qualifies the bounded packet reconstruction and native pixel
path, not a physical camera, live transport, capture synchronization, durable
custody or the release matrix. See `docs/RTP_JPEG_REFERENCE.md`.

## Static ONNX detector shape programs (2026-10-31, reference)

The native importer now evaluates source-authored static shape programs instead of
requiring an external graph simplifier for these bounded detector heads. `Shape-13`
reads validated dimensions; constant INT64 `Gather`, `Squeeze`, `Unsqueeze`, `Concat`,
`Identity`, `Add`, `Sub`, `Mul` and `Div` build exact scalar/vector controls for existing
reshape and split lowering. Negative indices, scalar-versus-vector broadcasting and
truncation toward zero retain their ONNX semantics. Overflow, division by zero, dynamic
integer data and unsupported schema attributes refuse. The profile admits at most eight
control elements and charges every generated value to the cumulative import allowances.

No runtime integer operator, new frozen IR encoding or foreign production dependency is
introduced. Metadata-only parameter uses can disappear from runtime weights; simultaneous
data uses and all runtime input bindings remain. A retained 1,416-byte synthetic Conv/head
fixture computes its reshape and channel partitions from the original shape subgraph,
lowers to seven existing data operators and two F32 weights, and executes through the
actual scalar executor before and after canonical graph/Safetensors artifact reload.

The focused native target passed **19 tests** (17 new cases and two executor smoke tests),
including independent output oracles, exact 328-byte aggregate admission, values above
2^53, signed division, negative/repeated indices, malformed/unused controls, source-name
collisions, all truncated prefixes and cancellation checkpoints. Strict scoped library,
shape-target and previous detector-target Clippy passed without allowances. The full model
package regression was not rerun for this checkpoint; no full CLI, trained-detector or
release qualification is claimed. See `docs/onnx_import.md` and `docs/ONNX_PACKAGE_IMPORT.md`.

## Retained in-band recording replay (2026-10-31, integration)

File ingestion and codec sniffing now select the added native `avc3`/`hev1` profile.
An explicit versioned omission marker retains the complete original sample entry,
while every sample and all remaining source bytes keep their exact custody tiling.
Current H.264/H.265 ranges bootstrap from that retained entry and the selected IDR/IRAP,
then carry bounded parameter state through later samples. Cold replay can therefore
recover a later configuration generation without reopening the original input path or
silently substituting first-GOP parameters.

New in-band reconstructions bind distinct `mp4-inband-bootstrap:v3` decoder identities
in the existing frame-receipt slot. Native publication/cold reads, pixel-change output,
direct file/video decoding and video approval plans carry the actual reconstruction
generation. Conforming historical static-source receipt bytes remain unchanged.
Fixed watch/corroboration/long-dwell/cascade/health/tolerant recipes select historical
range aliases and explicitly refuse the added import marker. Malformed multi-picture
or incomplete-picture samples now refuse in both generations; no compatibility promise
preserves incorrect source attribution. Any range failure clears staged outputs and
makes the range terminal, including cancellation and source-read failure.

The shared sample-boundary implementation is the exact production code exercised by
the native media tests, whose full **413-case** regression passed. Scoped container and
codec Clippy passed without allowances; the final model detector target also passed
16 cases and strict scoped Clippy. The new retained-custody/publication and complete
CLI tests are authored and source-reviewed but **have not executed**: building the full
asynchronous reference dependency exceeded this shared host's memory limit. Native
boundary verification does not establish end-to-end retained-runtime qualification.
See `docs/RETAINED_DECODE_WORKFLOW.md` and `docs/MP4_INBAND_CONFIGURATION.md`.

## Native in-band MP4 configuration and atomic sample boundaries (2026-10-31, reference)

The opt-in `AvcMp4::parse_inband*` entrypoints now admit bounded `avc3` and actual
in-band `hev1` configuration, including empty/partial sample entries, same-ID SPS/PPS
replacement and later entry-only PPS activation. Indexed and fragmented recordings share
the checked sample/configuration join. Exact referenced parameter bytes, original spans,
sample ticks and configuration generations survive extraction. Every selected random-access
range and following GOP must obtain each definition from the original entry or within that
range; an earlier GOP cannot silently supply a missing dependency. The historical parser
entrypoints and conforming static-source extraction bytes retain their existing behavior.

`InbandSampleEntry` provides cold bootstrap from the original entry and selected sample.
Its bounded owned streaming configuration handles subsequent tuple changes, accumulates
input/NAL/table/sample allowances and becomes terminal after failure or cancellation.
The shared native access-unit driver stages output until exactly one complete picture is
validated, with a precise leading-RASL exception for HEVC. Non-flushing pending-picture
queries catch a complete picture followed by an incomplete second picture. Early refusal
of a second picture also bounds temporary surfaces. Display-order reordering remains intact.

All **413 native media tests passed**: 88 container, 165 H.264 and 160 H.265, including 27
in-band configuration tests, nine tests of the exact production sample-boundary driver
and six codec boundary tests. Sixteen synthetic recordings match strict independent
FFmpeg 6.1.1 pixel oracles across resolution changes, multiple parameter IDs, B ordering,
multiple/dependent slices, fragmented/indexed layouts and 1/2/4-byte NAL lengths.
Removing the required entry-only PPS makes both dedicated oracle recordings fail.
The Rust tests invoke only native implementations. Main10 metadata admission does not
upgrade the native HEVC pixel profile. See `docs/MP4_INBAND_CONFIGURATION.md`.

## Executable anonymous handoff query (2026-10-31, reference)

`fss-scene-fuse handoffs` now exposes the native continuity planner through a strict,
bounded owner-local JSON query. It retains every declared tracklet and ordered-pair
disposition, ranked globally consistent path covers, the complete admitted implicit
family, the all-singleton explanation and both full native certificates. Source, clock,
calibration and model handles remain explicit caller assertions; this standalone path
does not fabricate source authentication or a deployment ledger anchor.

The command accepts an exact input-document SHA-256 pin, shared solver-work allowance,
deadline and complete-report byte limit. Cancellation and native budget errors preserve
their typed stable codes. A requested report is exclusively created as a private file
after complete computation; its newline-terminated bytes match stdout. Existing paths,
symlinks, unknown/duplicate fields, coercive integer spellings and truncated answers
refuse. The existing simultaneous scene-reconstruction interface remains available.

The complete graph package passed **238 tests** (208 prior, 18 continuity and 12 actual
production parser/adapter/renderer tests). The final 12 adapter cases and scoped graph
lint passed again after typed-error integration. A real native invocation produced the
9,270-byte three-camera report with two cost-22 alternatives, five admitted links, twelve
pair dispositions and the cost-40 all-singleton cover. Both schemas pass the offline
reference validator (102 references, zero new findings); the exact report passes the
scoped instance checker and all twelve invalid report mutations refuse. The four CLI
file/context tests are authored but not executed: full CLI/reference compilation remains
blocked by the asynchronous dependency's shared-host memory demand. See
`docs/SCENE_HANDOFFS.md`; this is not release or authenticated-association qualification.

## Global anonymous tracklet handoff paths (2026-10-31, reference)

The native `continuity` planner composes up to 32 camera-local tracklets into globally
consistent anonymous paths using the existing certified Hungarian/Murty assignment
implementation. It prices declared links and path births/ends, retains every original
tracklet, and returns all ordered-pair dispositions with complete source/generation pins.
Missing, invalidated and redacted support disables incident links while retaining the
member as a singleton. A shared property/session/privacy/clock scope and compatible
model generations are mandatory; same-camera links also preserve camera/calibration
generations. These inputs remain owner declarations, not authenticated source custody.

Full capture intervals must prove strictly forward order and satisfy the transit window
for every locally valid endpoint choice. Widening uncertainty cannot add an admitted
link. Failure of this conservative gate means a link is not established by this profile;
it does not prove physical impossibility. The complete admitted DAG and in/out-degree
constraints preserve the exact implicit family, including an explicit all-singleton
explanation. Displayed alternatives are an exact ordered prefix with conservative
exhaustion reporting. No path or cost becomes a physical identity or probability.

Eighteen native continuity contracts and all 208 prior graph tests passed. The new tests
include 256 exhaustive small edge-subset cases/permutations, 96 interval-widening cases,
every cancellation checkpoint, exact shared operation/output budgets, numeric extremes,
and the maximum 32-tracklet/992-declaration input. The actual paired query adapter also
passed 12 native tests. Scoped kernel/test Clippy passed with only four independently
confirmed pre-existing graph lint categories; the full strict baseline remains unchanged.
The additive assignment cancellation wrappers preserve successful legacy outputs and
counters. See `architecture/continuity_reference.json`; source authentication, simultaneous
multiview fusion, identity accuracy and full association qualification remain open.

## ONNX detector branches and padded spatial pooling (2026-10-31, reference)

The source-preserving ONNX importer now admits static opset-13 `Split` with up to
eight outputs, including equal and explicit positive partitions and negative axes.
Each branch lowers to the frozen native `Slice` operator and preserves source output
order and exact F32 bits. Embedded partition controls remain import-only; all emitted
nodes, tensors and copied controls consume the existing cumulative admission budgets.
Other operators retain their one-output restriction. The importer also admits explicit
nonzero `MaxPool` padding under the existing floor-mode, dilation-one native geometry
contract. Every admitted window overlaps real input, so padding cannot inject zeros
into negative-valued feature maps.

This supplies detector channel branches and spatial-pyramid pooling without adding
runtime operators, changing the frozen IR or acquiring a foreign production runtime.
A retained synthetic Conv/Split/three-pool/Concat/head fixture executes through the
actual native scalar executor both before export and after canonical graph/Safetensors
reload. Independent array oracles cover partitions, signed-zero/extreme bits, asymmetric
padding, strides and negative-only pooling. Malformed controls, source collisions,
unsupported profiles, cancellation and exact aggregate limits refuse without a graph.
The complete model-IR package passed **186 native tests**, including the 16-test detector
block target and the unchanged canonical baseline fixture. This verifies the admitted
blocks, not a newly qualified trained detector or full asynchronous package CLI.
See `docs/onnx_import.md` for the precise profile and fixture identity.

## Retained-source stream capacity and failover command (2026-10-30, reference)

`fss-event graph capacity` now exposes the native capacity planner against one retained
site/window snapshot. Operators declare camera rates, directed named links, recorder
acceptance limits, rate/cost units and failed nodes/links. Every selected sensor must be
known in the retained projection; positive whole-window coverage is reported separately
and never creates or suppresses a declared demand. An optional expected coverage digest
rejects stale source selection before solving. The complete strict JSON report carries
every camera shortfall, link/recorder flow, typed cut, source witness, composition witness
and both full certified solver proofs. Reordering declarations preserves the report;
changing a topology or failure assumption changes its bound identity.

The command is bounded and read-only. Source support is selected in one cancellable pass;
source read/projection bounds remain independent of the shared native solver allowance.
Unknown declarations, stale source, cancellation, overflow or oversized complete output
refuse without a partial report. Schema/reference validation passed with zero new findings;
the catalog retains its 39 unrelated existing findings. Six CLI adapter tests and one cold
retained-custody process test cover replay, source-path deletion, changed windows, failover,
zero-support sensors, stale pins and unchanged storage, but are **authored and unexecuted**
under the existing asynchronous dependency build limit. Independent API/source review and
scoped formatting passed; the underlying graph package's 208 native tests passed separately.
This command plans aggregate splittable capacity and does not measure throughput or activate
streams. See `docs/STREAM_CAPACITY_PLANNING.md` and `schemas/stream_capacity.v1.json`.

## Native HEVC Main tile decoding and retained generations (2026-10-30, reference)

The native H.265 decoder now admits bounded uniform and explicit tile layouts for Main
and Main Still Picture 8-bit 4:2:0. Raster/tile-scan conversion, escaped substream entry
offsets, CABAC/QP resets, spatial predictor isolation and independent deblock/SAO tile
boundaries are implemented. Logical slices and every dependent segment must separately
satisfy tile-containment rules. Minimum tile geometry counts padded final CTBs, admitting
partial picture edges correctly. Tiles with WPP and unsupported profiles still refuse;
incomplete pictures never publish partial surfaces and recover only through the existing
IRAP boundary.

Current recorded/media/container owners reach the tile-capable decoder. An explicit v1
constructor/range alias preserves historical tile refusals for fixed watch, tolerant,
whole-recording/incremental dwell, cascade and health recipes. Untiled input histories keep
their exact receipt bytes; accepting a tiled PPS selects the new generation for subsequent
frames. Publication, pixel-change and reports bind actual frame identities; current video
plans bind the expanded admission generation.

The complete native HEVC package passed **157 tests**, including 29 new tile contracts.
Nineteen positive authored streams match independent strict FFmpeg I420 digests, covering
nonzero residuals/QP, nonzero P motion, two-dimensional/unequal tiles, partial CTBs,
dependent slices, emulation prevention and visibly active deblock/SAO boundaries. A separate
nonconforming segment fixture verifies normative refusal even though FFmpeg tolerates it.
Strict all-target Clippy passed without allowances. Independent core/specification and
retained-caller review passed after correcting two conformance defects. Cold-publication,
legacy-byte and operator-plan regressions are authored and reviewed but unexecuted under
the existing reference/CLI dependency memory limit. See `docs/hevc_tiles.md` for the exact
profile, bounds, generation behavior and oracle provenance; no Main10 or production
qualification is claimed.

## Native ONNX detector feature-map upsampling (2026-10-30, reference)

The generic importer now lowers static Resize-13 nearest-neighbor upsampling of rank-four
NCHW feature maps into the existing frozen Reshape/Concat operators. Spatial integer scales
1..64 may be supplied as exact F32 scales or INT64 output sizes; batch/channel dimensions
remain fixed. Both asymmetric/floor and the default half-pixel/round-prefer-floor profiles
produce the mathematically identical repeated samples under this restriction. Exporter
Constant nodes, empty optional ROI/scales and shared control/data values are handled without
creating empty runtime tensors or dropping execution parameters. Unsupported interpolation,
coordinate profiles, fractional/downsampling scales and dynamic controls explicitly refuse.

All **170 native model-IR tests** passed. The new nine-test target includes 100 combinations
checked against an independent coordinate-formula oracle after actual canonical graph and
Safetensors reload through production scalar execution. A convolution/upsampling/dense-head
case, exact F32 bit preservation, naming collisions, quota boundaries and cancellation are
also covered. Strict library/Resize-target Clippy passed without allowances. Source bytes,
frozen operator IDs and prior canonical graph encodings are preserved; the distinct importer
identity commits the new lowering. No claim of arbitrary Resize or trained-detector quality
is made. See `docs/onnx_import.md` for the precise profile.

## Native camera-stream capacity and failover planning (2026-10-30, reference)

`fss_graph_algorithms::stream_capacity` now composes the existing certified maximum-flow
and minimum-cost-flow owners into an exact operational planning query: maximize aggregate
camera delivery, then minimize declared routing cost. Inputs explicitly name directed links,
parallel-link identities, positive camera demands, recorder acceptance limits, rate/cost units
and failed nodes/links. Every camera demand remains present even when its attachment fails.
Complete camera, link and recorder rows retain delivery/shortfall, inactive declarations,
the typed limiting cut and both full solver proofs. Final conservation and cut saturation are
checked against the cost-optimal flow under one work/output allowance and cancellation probe.

All **208 native graph tests** passed, including 18 new capacity contracts. Independent integral
flow enumeration checks 256 tiny networks and failure variants on 64 seeded networks; further
cases verify parallel routes, recorder bottlenecks, zero-cost cycles, permutation identities,
numeric extremes, every cancellation checkpoint and exact shared budget boundaries. Existing
successful solver outputs, counters and identities are preserved by additive cancellation
wrappers; signed intermediate cost arithmetic is checked. Focused Clippy passed with only four
unchanged baseline lint categories allowed. Strict all-target Clippy still reports those same
existing findings. The bounded composition contract is `architecture/stream_capacity_reference.json`.
This is conditional aggregate splittable routing, without measured throughput, per-camera
fairness, individual-session multipath support, stream activation or production qualification.

## Static ONNX constants and detector-head shape operations (2026-10-30, reference)

The general opset-13 importer now admits finite F32 Constant nodes and exact embedded
INT64 controls for Reshape, Squeeze, Unsqueeze and positive-stride Slice. Controls support
negative axes, inferred/copied reshape dimensions, clamped Slice endpoints and empty vectors
where the operator permits them. Compile-time integers and empty vectors never become
runtime tensors; control-only values are excluded from exported parameters. Runtime data
uses remain bound, and the complete original ONNX source remains available for provenance.
Source ordering, namespace collisions, aggregate byte/work quotas and cancellation are
enforced across initializers, constants and generated native nodes. Existing frozen operator
IDs and canonical graph encodings are unchanged.

The full native model-IR package passed **161 tests**. A frozen convolution-to-dense-head
fixture executes through the unchanged production scalar executor and exports its native
graph/weights; additional tests cover raw/typed constants, scalar/empty controls, negative
axes, extreme slice indices/steps, malformed fields, source order, truncation and limits.
Strict library and structural/export-target Clippy passed without allowances. This extends
the existing package import profile; runtime integer/dynamic shapes, reverse-stride Slice,
other ONNX opsets and trained-model qualification remain outside the admitted contract.
The full asynchronous reference/CLI build remains subject to its existing memory limit.
See `docs/onnx_import.md` for the precise conversion and execution scope.

## Native progressive JPEG and generation-aware retained replay (2026-10-31, reference)

The existing native JPEG luma/RGB entrypoints now decode self-contained 8-bit Huffman SOF2
grayscale and YCbCr 4:4:4/4:2:2/4:2:0, including spectral scans, DC/AC refinement, EOB runs,
restart intervals and odd dimensions. Coefficients are bounded to 32 MiB, scans to 256, and
all work is cancellable and charged before complete-image publication. Progressive decoding
reaches retained file decode, direct package/RGB inference and direct HTTP RGB capture.

Baseline entropy/parser/transform sources, pixels, actual work, keys and decoder identities
remain unchanged. Progressive outcomes have distinct source-bound generations; retained
success/refusal keys use their actual receipt identity. Historical unsupported-SOF2 refusals
can reopen/replay explicitly while a new progressive success coexists. Existing temporal,
detector/sentinel/cascade, calibration and HTTP/reconnect recipes retain explicit baseline
entrypoints, preserving old refusal-as-gap behavior without silently changing their generations.
The lab command reports actual completed generations and explicit uncompleted work.

The full native codec package passed **99 tests**, including 12 progressive contracts; strict
all-target Clippy passed. All eight independently encoded progressive fixtures reproduce their
baseline partners' native luma and RGB exactly, with separately retained FFmpeg luma within
one sample value. Existing malformed-media gauntlets still pass. Native twin MJPEG and HTTP
pipeline contracts also passed **11 tests**. Reference cold-replay and lab-report regressions
are authored but unexecuted under the existing asynchronous dependency build limit. No
arithmetic/12-bit/hierarchical JPEG support or production qualification is claimed. Generation
preimages and the exact supported scope are in `crates/fss-codec-mjpeg/BASELINE_GENERATION.md`.

## ONNX-to-detector-package provisioning command (2026-10-31, reference)

`fss-infer import-onnx` now connects the admitted general ONNX profile to the existing FMPK
RGB detector package format used by `package-detect` and its sampling workflows. Independently
pinned local source, recipe, license and notice inputs produce a deterministic archive retaining
the complete original ONNX. Explicit NCHW input, preprocessing, decoded-head layout, class labels,
generations and license decisions are required. Shape/field mismatches, unapproved licenses,
oversized metadata, wrong pins and exhausted bounds refuse. The existing package/license/CPU
loader verifies the archive before an exclusive new output file is opened; nothing is activated.

The conversion path is supported by the **139 passing native model-IR tests** described below,
including actual production Safetensors parsing and scalar execution of a rank-four RGB input
through a batched dense head. Six package/CLI tests additionally cover archive round trips,
retained-JPEG inference, refusals, output pins and overwrite protection, but remain **unexecuted**:
the locked Asupersync dependency exceeds this environment's build memory limit. Independent
source review and scoped formatting passed; schemas have no new validator findings. The native
artifact tests do not establish full CLI/runtime qualification or trained-model quality. Existing
opset-11 YOLOX conversion is unchanged. See `docs/ONNX_PACKAGE_IMPORT.md` for the exact command,
recipe, supported profile, source-retention contract and remaining limits.

## Camera placement under shared dependency failures (2026-10-31, reference)

`fss-cover placement --failure-action ID=COST=SENSOR[,SENSOR...]` now evaluates camera
additions against declared common power, network, host or other dependency losses alongside
individual sensor losses. Each selected action is charged once and overlapping memberships
are unioned. Proposed cameras participate only when installed. The exact optimum returns
typed failure actions, affected sensors and an unseen-path witness under explicit cost units,
one cumulative work budget and cooperative cancellation. Unknown members and partial optima
refuse. Existing individual-loss mode and canonical bytes remain unchanged.

The full native graph package passed **190 tests**, including 11 new shared-failure contracts
and 160 seeded tiny cases checked against independent simple-path/set-cover enumeration.
Focused Clippy passed with four unchanged baseline lint categories allowed; strict all-target
Clippy still reports those existing findings. Six CLI unit cases and a retained-custody process
extension are authored but unexecuted because of the existing asynchronous dependency build
limit. Required schema/domain registrations remove all new-feature scanner findings; 39
unrelated existing findings remain. This is exact conditional advice about declared failures,
not measured reliability, installation authority or production qualification. See
`docs/robust_camera_placement.md` and `architecture/shared_failure_placement_reference.json`.

## Source-preserving native ONNX artifact export (2026-10-30, reference)

The general ONNX importer now exports its validated graph and exact finite F32 parameters
to the existing canonical Model IR and Safetensors formats, retaining the complete original
ONNX bytes and their independent source pin. Generated Gemm parameters remain bound; tensor
names are escaped losslessly; graph/header/weights/aggregate byte limits are checked before
output allocation. Cumulative work includes the original import, and cancellation never
returns partial artifacts. Existing graph/operator identities and canonical bytes are unchanged.

The pinned native `fss-model-ir` suite passed all **139 tests**, including 12 new export cases
and two included production executor tests. New cases read exported weights through the actual
production Safetensors parser and execute the decoded graph through the actual production scalar
executor, including an RGB-shaped dense-head graph. Exact quotas, cancellation, generated weights,
escaped names and signed-zero/subnormal bits are covered; the frozen legacy Add bytes still match.
Scoped Clippy passed with only the pre-existing parser `chunks_exact_to_as_chunks` allowance.
This validates conversion artifacts, not the full asynchronous reference runtime, package CLI,
model quality, activation or release qualification. See `docs/onnx_import.md`.

## Native HEVC dependent slice segments (2026-10-30, reference)

The Main-profile 8-bit 4:2:0 decoder now reconstructs dependent slice segments.
Picture-local header inheritance, CABAC probability and QP continuation, wavefront
snapshot precedence and shared logical slice tags preserve prediction, reference maps
and filtering across segment cuts. Every segment consumes the existing bound. Active
parameter and picture-identity fences reject mixed contexts; identical parameter
retransmissions remain valid. Early malformed NALs now clear unfinished state so the
next good IRAP can recover immediately. Skipped RASL headers retain only bounded
inheritance and never become decoded pixels. Receipt formats and labels are unchanged.

All 128 native H.265 tests pass on pinned `nightly-2026-08-31`, including all 48 old
pixel-conformance cases, 20 dependent-segment cases, six skipped-RASL contracts and
the existing hostile/malformed-media gauntlets. Ten authentic encoded fixtures yield
11 independently frozen FFmpeg frames; coalesced controls, QP changes, deblocking,
wavefront cuts and a real IDR-to-P-skip sequence all match. Weighted P/B header fields
are checked separately; a dependent B-picture pixel oracle is not claimed. Fixture
regeneration is byte-exact. This advances WP-060's native media path; Main 10, tiles,
physical-device interoperability and full release qualification remain open. See
[HEVC dependent segments](docs/hevc_dependent_segments.md).

## Native ONNX Gemm import and execution (2026-10-30, reference)

The offline digest-pinned ONNX importer now lowers Gemm-13 into the frozen native
Transpose, MatMul, Mul and Add operators. It admits rank-two matrices, any nonzero
signed transpose flags, finite F32 alpha/beta and an optional bias that broadcasts
into the fixed result shape. Matrix multiplication precedes alpha scaling to retain
F32 evaluation order. All source names are reserved before expansion, and generated
nodes, intermediates and scalar parameters consume the existing import allowances.
No operator, dependency, source initializer or Model IR v1 encoding changes.

All 125 native Model IR tests pass on pinned `nightly-2026-08-31`. Fourteen added
feature cases execute the actual unchanged production scalar executor, including
dense-head replay, 25 transpose combinations, seven bias forms, exact rounding,
collision/forward-reference refusals, expansion budgets and cancellation. A literal
legacy Add graph remains byte-exact. Scoped formatting and the narrow new-target
lint check pass; strict all-target Clippy retains its existing parser/test findings.
This advances FSS-138 / WP-080's offline library importer, not an ONNX CLI workflow,
model activation or full runtime qualification. See [ONNX import](docs/onnx_import.md).

## Native H.264 type-1 picture ordering (2026-10-30, reference)

The pure-Rust AVC decoder now admits picture-order-count type 1 within its existing
progressive 8-bit 4:2:0 profile. Bounded reference-offset cycles, signed slice deltas,
non-reference pictures, frame-number wrap and IDR/MMCO 5 reset feed the existing
reference-picture and display-order machinery. Inconsistent multi-slice identity,
overflow and invalid headers refuse without a partial successful picture. Retained
file and native RTSP consumers use this same decoder; existing type-0/type-2 pixels,
receipt encodings and decoder labels remain unchanged.

All 162 native codec tests pass on pinned `nightly-2026-08-31`, including three new
real encoded streams with 19 independently frozen FFmpeg frame hashes, eleven
focused ordering/bounds tests, and two actual RTP-to-decoder integrations covering
fragmentation, packet reordering, sequence wrap and exact source byte spans. The
previous pixel corpus and 2,000-mutant malformed-media gauntlet also pass. This closes
the specific FSS-124 decoder admission gap, not its aggregate physical-device or
release qualification. See [native H.264 picture ordering](docs/h264_picture_order.md).

## Durable ONVIF Create responses and cold recovery (2026-10-30, reference)

Native PullPoint capture now commits every admitted complete final Create response
before HTTP/SOAP, correlation, endpoint or later clock refusal can discard it. The
additive `create-outcome` record keeps the exact body, transport observations and
original intent closure, including malformed, refused and empty replies. A raw response
alone grants no poll, cleanup or retry authority. Transport loss before a complete
response still leaves an unresolved intent and an unknown camera result.

`fss-onvif-metadata control recover-created` explicitly reconstructs the unchanged
successful Created v1 marker from exact usable raw custody after restart. It verifies
the original source/root/intent, current access and deletion state, strict correlation
and approved endpoint scope before local publication. It sends no network requests and
cannot reset the existing operation fence. Exact retries preserve identities; known
receipts survive post-commit refusal and output failure. Catalog, holds and deletion
include raw outcomes without rewriting legacy control or batch encodings. See
[ONVIF metadata recovery](docs/onvif-metadata.md#recover-an-interrupted-created-marker).

Eighteen new named regressions cover raw-custody refusal/corruption matrices, crash and
cancellation cuts, exact legacy Created reconstruction, real TCP ordering, cold native
recovery, operation-fence preservation and strict CLI approval parsing. Independent
source review and scoped formatting pass. Native execution remains pending because the
shared environment killed pinned compilation of the unchanged Asupersync dependency.
Physical-device/Profile M interoperability, the FSS-046 aggregate and release
qualification remain open.

## Exact robust camera-placement analysis (2026-10-30, reference)

The registered `ALG-INTERDICT-001` now includes a bounded exact camera-addition mode.
It chooses among explicitly declared candidates to maximize the minimum sensor-loss
cost needed to open an unobserved entry-to-target route, subject to separate named
installation units, cost and count limits. Baseline and defended paths, removal sets,
canonical ties and work/output witnesses remain visible. Every nested search shares
one cancellable allowance; an exhausted request refuses without an approximate optimum.
Existing interdiction formats and identities remain unchanged.

`fss-cover placement` exposes the same solver over committed deployment coverage.
Baseline support requires one positive retained witness spanning the whole requested
window; proposed camera coverage, directed movement and both cost scales remain explicit
hypothetical declarations. Complete JSON reports include the original anchor and source
witness, unsupported zones, selected additions and baseline/defended removal paths.
Stale source pins, exhausted work, cancellation and insufficient output bounds refuse
without a partial optimum. Six focused command cases and a native cold-custody/schema
contract are added. Their execution remains pending: the pinned native CLI build was
killed by the shared environment's memory limit in the unchanged Asupersync dependency.
All 94 JSON schemas and 453 references validate; this is not full qualification.

All 11 focused native tests passed on pinned `nightly-2026-08-31`, including 180 seeded
comparisons with independent exhaustive placement using the existing interdiction
oracle, cancellation, budgets, output limits and numeric/input failures. The result is
advice under explicit coverage and movement assumptions; physical sight lines, current
health, shared-failure independence and effect authority are not established. The
aggregate bead and qualification remain open. See [robust camera placement](docs/robust_camera_placement.md).

## Health-screened trained-package zones (reference)

An explicit `fss-event package-zones analyze --require-health-screening yes` now combines exact
retained class-selected geometry with native historical-health diagnostics. The additive v2 path
loads one bounded catalog and assesses each distinct source frame once. Raw assigned boxes,
geometric relations and confirmation remain visible, while missing, incomplete or suspect
screening interrupts positive zone/crossing/dwell support. A clear finite screen is not a healthy
camera or coverage certificate, and unavailable screening cannot imply departure or absence.

The retained report closes over matching diagnostic records and traces alongside its original
source. Cold reads and retention revalidate relevant current health/privacy/deletion custody;
later findings or missing proof refuse the selected report without rewriting old evidence.
Current-operation catalog/read/trace work is separately bounded and reported. Existing unscreened
v1 behavior and canonical bytes remain unchanged. Six new native integration cases, a temporal
gate case and the actual CLI fixture cover unknown, partial, clear and frozen screening, late
diagnosis, source/privacy changes, corruption, budgets and legacy compatibility. The pinned native
run at `67266b1` passed all 12 package-zone integrations, all six observation units and all four
source-shape regressions ([run 41093354674](https://github.com/Dicklesworthstone/franken_surveillance_system/actions/runs/41093354674)).
The real CLI exposed a shared nested-schema reference resolver defect; that resolver now retains
the document root and all 28 validator regressions pass. Full CLI re-execution remains pending.
See [package zones](docs/PACKAGE_ZONES.md).

## Native AVC/HEVC incremental dwell (reference)

Supported flat H.264 and H.265 imports can now use bounded hot continuation and retained cold
recovery through the existing native decoder, foreground, tracker, dwell and optional health
owners. Scheduling boundaries preserve buffers and original cumulative allowances. New v3
checkpoints bind exact source/codec/policy identities, coding consumption, processed display
frames, explicit HEVC RASL omissions and native drain state. A decoder that consumed every input
but still holds a display frame remains incomplete; cold recovery reproduces the exact saved
prefix and drain before continuation. Checkpoint validity covers the complete consumed capture
interval hull, including reordered B pictures.

The CLI exposes these distinctions in `fss.incremental_dwell_progress.v2`; MJPEG checkpoint and
progress bytes remain unchanged. Final detector, health, fusion and event publication keep their
existing native admission. Partitioned sources and tolerant inter-coded continuation remain
explicit refusals. This is sampled unclassified dwell, not continuous physical presence or an
absence certificate. Seven focused native regressions and actual CLI/process schema fixtures
cover hot/cold equivalence, reordering, CRA/RASL, budgets, cancellation and publication. The
pinned native run at `67266b1` passed all seven new video cases and all 75 long-dwell tests
([run 41093354674](https://github.com/Dicklesworthstone/franken_surveillance_system/actions/runs/41093354674)).
The actual unscreened 300-frame AVC CLI also passed cold continuation, schema validation and
publication/retry. Its screened 300-frame oracle correctly refused the existing complete
finding-run bound; the CLI fixture now requires that refusal and exercises screened success on
a bounded 32-frame prefix. Screened AVC and HEVC CLI re-execution remains pending. Source,
format and schema checks pass; no release qualification is claimed. See
[incremental dwell](docs/incremental_dwell.md).

## Authenticated native probe evidence in investigation cases (reference)

A retained `investigate --transition probe` can now explicitly cite its native result to an
existing case, exact predecessor revision and selected hypothesis, with support or counterevidence
chosen by the caller. Linking also requires the exact pre-work subscription-state digest. The
native owner compares that digest while holding its journal writer before reserving source work
or performing an action. A blind retry after native publication or case linkage therefore cannot
silently spend another attempt or attach a different result.

Native publication, case citation and output charging are separate durable stages. The citation
authenticates the immediately preceding native Publish/Release record, full subscription progress,
original pending/report/payload identities, native session and authority, and the case CAS. Replay
verifies physical adjacency before restoring state or repairing an incomplete tail. The case
continues to distinguish explicit evidence use from a hypothesis assessment or authorized effect;
the original native delivery root and the later citation root remain separate.

Native ledger and effect heads preserve the canonical SHA-256 zero root for empty histories,
so an investigation can cite a retained probe before the first effect has occurred. Evidence,
publication, request and authority-state identities still require nonzero digests; exact custody
and cold replay comparisons are unchanged.

`probe-citation` provides an explicit historical lookup after restart or lost output. A currently
authorized case reader can recover the original receipt after the source session closes, without
reopening its recipe, revalidating source or charging a native attempt. The projection identifies
historical custody and does not substitute a same-name subscription owned by the current reader.
An absent link never proves that native work did not occur or authorizes an automatic retry.

If a complete context cannot be delivered after a stage commits, a bounded registered response
preserves the known native, case and charge receipts, exact historical lookup coordinates and
remaining uncertainty. Its cognitive payload and compression receipt are explicitly absent.
The requested view is unchanged, and no truncated cognitive result or implicit ACK is returned.

Fourteen native citation-owner regressions, all nine real-deployment admission contracts and
all four probe-output units passed in the pinned `67266b1` native run. They cover cold recovery,
forged custody, case/source scope, exact CAS, partial append cuts and retry fencing. The real
Case-view overflow workflow also passed. Two complete linked Forensic replies then exposed
redundant summary bytes beyond the registered ceiling: successful linked responses now carry
all detail once in their required context pack, leaving the optional proposition summary empty.
Compaction does not drop or alter required pack items or widen the registered output ceilings;
refusal and historical-lookup summaries are preserved. Native re-execution of that compaction
and the remaining CLI/MCP recovery contracts is pending.
See [retained investigation probes](docs/investigation_retained_probes.md).

## Agent investigation of retained native probes (reference)

`fss investigate` and MCP `investigate` now expose explicit probe, inspect, exact-receipt ACK,
discard and adjacent-window advance transitions over an already registered retained-source
supervision subscription. The agent surface shares the companion supervisor's stored recipe
decoder, actual native evaluator, source validation, durable reservations and pending-delivery
owner. It checks the live session, investigation grant and explicitly supplied authority root
before work and rechecks the native delivery against current protected session context.

The additive cognitive-envelope V2 carries its actual typed context pack and compression receipt.
The required pack preserves every admitted native decision, window, observation, calibration
qualification, common-cause cluster, counterfactual, exclusion and health warning. A concise
summary refers to exact matching pack items; detailed evidence is carried once. Packaging
completeness applies to the admitted projection, while source omissions and uncertainty remain
explicit. No implicit ACK, case assessment, provider registration or external effect is performed.

Complete serialized responses are priced before release and durably debited from the existing
session allowance. The default 5000-token Case ceiling remains unchanged; complete reports can
explicitly select the existing 16000-token Forensic view. There is no silent view promotion.
Oversized output refuses without hiding a retained pending receipt or refunding spent native
work. A separate
probe contract profile admits the new payload without changing legacy basis bytes, public-row
encodings, session recovery or the closed V1 schema.

The pinned compiler executed all 178 core unit tests successfully, including the V2 proof-pair
and legacy/probe profile regressions. The 182 focused registry/robot-document Python tests pass.
Real CLI/MCP retained-supervision integration fixtures cover current admission, native inventory
preservation, full-wire accounting, restart, replay, exact ACK, scheduled advance, deletion and
complete-output refusal; execution of those dependency-bearing native fixtures is pending.
See [retained investigation probes](docs/investigation_retained_probes.md).

## Retained detector-class zones and sampled dwell (reference)

`fss-event package-zones analyze` now derives complete image-zone observations from an exact
retained trained-package analysis and one selected vocabulary label. The native owner uses each
track's actual assigned detector box and its confirmation state at that sample. Predictions,
earlier tentative samples, clipped silhouettes, privacy-masked areas and missing observations
cannot count as inside occupancy. Observed boundary crossings remain distinct from a continuous
presence claim, and explicit capture-time assumptions are required for sampled dwell.

The complete report preserves every source frame and track/zone/frame cell, observed transitions,
interruptions and qualifying dwell run. Processing admits at most 16 zones, 64 source frames,
8192 total cells and 16384 events, with complete canonical and JSON byte ceilings. Source custody
is verified through the existing package owner; no inference is rerun and no foreground proxy
substitutes for the selected detector class.

An exact principal/report/root approval retains configuration, analysis and complete derivation
through existing root-last publication and cognition custody. `package-zones read` reconstructs
the selected report after restart, including current source, privacy and deletion checks; exact
retry preserves its original retention anchor and damaged custody is never repaired implicitly.
Reports do not grant calibrated classification, physical identity, continuous occupancy, absence
or effects, and explicitly state that this operation has not independently screened source health.

Six native integration contracts, native temporal/geometry tests, an actual-tracker lifecycle
comparison and a cross-process CLI/schema workflow cover these boundaries. Positive fixtures run
a synthetic numeric FMPK model through real JPEG/Conv2d/Reshape execution; the bundled trained
YOLOX model independently exercises clipped-box refusal. Scoped formatting, Python syntax and
schema checks pass; native Rust execution is pending. See [package zones](docs/PACKAGE_ZONES.md).

## Cold continuation after a retained RTSP retryable failure (reference)

The native campaign owner now derives a sealed continuation summary from the exact retained
finish chain: spent attempt ordinals, remaining original attempts, durable pictures, successful
attempts and the first failure. An explicitly approved retry-history continuation can use that
summary without erasing a shortfall or recreating an earlier capture epoch. The original attempt
schedule, generation, output paths and limits remain pinned; cold history verification is
separately bounded, and the original backoff is repeated before the next attempt. Ordinary
reconnect still stops at its first later success; an all-attempt campaign still fails when an
earlier required attempt failed. Both preserve the historical failure and aggregate totals.

Continuation checks the live publication namespace for any later start, finish, broken root or
unfinished publication before adoption and again before starting another attempt. An older
historical prefix remains inspectable but cannot authorize replay of an already used ordinal.
Unfinished attempts, unknown outcomes, unresolved recovery/control work, exhausted schedules and
terminal campaigns refuse. Existing campaign, attempt and success-only continuation encodings
remain unchanged; retry-history adoption uses its own approval domain.

Native history contracts, controller contracts and two actual loopback subprocess restart fixtures
cover exact failure accounting, stale-prefix refusal, immutable prior stores and no extra capture
after an ordinary reconnect succeeds. Pinned formatting and diff checks pass; native execution of this new
slice is pending. See [RTSP capture campaigns](docs/rtsp_capture_campaign.md).

## Original footage after reviewing trained-detector events (2026-10-30, reference)

Original-footage export now also accepts current operator-reviewed package events through the
additive FSSEXM01 version-four profile. The existing review owner authenticates every retained
successor; only its sealed lineage admits the exact original package analysis and source proof.
The current operator decision and complete review pins remain distinct from the original native
candidate's indeterminate, unclassified and uncalibrated interpretation. No inference is rerun.

The existing whole-source permission, exact source/root membership, destination-bound approval,
current privacy/deletion checks and final release revalidation apply. Further review invalidates
an older approval. Missing original or intermediate evidence refuses without output or repair.
V1/V2/V3 bytes remain unchanged; the separate V4 policy/domain/profile prevents reinterpretation.
Reference and real CLI regressions cover cold multi-review export, proof corruption, forged
native probability, cancellation, exact retry and independent offline verification. All 23
native export contracts and 14 CLI contracts passed in the
[supplementary reference run](https://github.com/Dicklesworthstone/franken_surveillance_system/actions/runs/40980790547),
including every new reviewed-package case. The CLI workflow also passed independently in the
[native capture run](https://github.com/Dicklesworthstone/franken_surveillance_system/actions/runs/40980790535).
See [reviewed original-footage export](docs/ORIGINAL_MEDIA_EXPORT.md).

## Closed-episode citations through captured learning (2026-10-30, reference)

The semantic execution-episode digest returned by `plan --close` now works as evidence in the
existing plan-targeted learning capture. Both capture and cold recovery recompute the identity
from the exact authenticated target episode. A genuinely retained sibling episode remains an
invalid citation, including when the two plans share one terminal operation. The extra identity
is included only when explicitly cited, preserving existing captures' evidence vectors and bytes.

This repairs the real plan/verify/close/feedback/learn integration failure without changing
promotion, policy or effect authority. Regression coverage preserves exact retry, cold inspection
and the retained-feedback boundary on refusal. The retained-calibration negative fixture also
reverifies its exact staged children so it reaches the intended historical withdrawal gate.
The native rehearsal reached durable feedback and learning publication, then correctly refused
to omit protected context from its 1,600-token Brief view. The rehearsal now explicitly requests
the registered EpistemicMap view and verifies all six recovered proof pins with zero critical
omissions. The strict instance validator now supports the registered numeric exclusive bounds
used by experience decay; its 23 tests pass, including malformed-bound refusal. Full native
rehearsal and legacy learning recovery are awaiting execution of these integration repairs.
See [captured episode experience](docs/AGENT_EXPERIENCE_REFERENCE.md).

## Durable follow with bounded waiting (2026-10-29, reference)

Owned follow subscriptions can now combine their exact durable cursor and explicit ACK with
`--wait-ms` in CLI and MCP. Pending pages and every real adjacent history transition return
immediately, including harmless transitions. Only a fresh source-verified quiet comparison at
the acknowledged current head may park; it creates no hidden pending page or implicit ACK.
The session writer is released before waiting, then live authority and the pinned semantic
scope are reacquired. Protected transitions still pass through adjacent replay.

History admissions, writer opportunities, comparisons and source-custody work accumulate across
the invocation. Timeout, cancellation, closed/changed session, source loss, invalid clock and
ambiguous history order return explicit failure with any already committed registration/ACK.
No response substitutes an old comparison for current truth or refunds prior work. Existing
immediate receipt formats remain unchanged; the read-only wait API refuses owned subscriptions
instead of dropping their durable scope.

Nine native contracts plus CLI/MCP subprocess and rendering cases cover pending replay,
ACK/cancellation/cold retry, released locks, adjacent wakes and bounded failure. All nine native
contracts, six CLI library cases and two MCP cases passed in the
[combined native run](https://github.com/Dicklesworthstone/franken_surveillance_system/actions/runs/40978826772).
Eight of nine subprocess integrations passed. The remaining fixture advanced with an unpublished
source, changing the current doctor verdict and correctly invalidating exact pending-page replay.
Its successful advance now uses canonical root-last publication and checks healthy custody;
a separate regression preserves resnapshot and an unconsumed pending receipt when unpublished
data changes the current diagnostic. Native execution of these fixture repairs remains pending.
The repository-owned native
entrypoint now includes the new follow, ONVIF reconciliation, original-footage and checkpoint
health workflows while preserving all existing checks and their failure status.
See [durable acknowledged waits](docs/AGENT_FOLLOW_WAIT.md).

## Terminal ONVIF capture obligations and cold reconciliation (2026-10-29, reference)

New stable capture reservations now pin their exact future Create intent in the original
immutable preparation. Dispatch requires that intent to have been freshly published in the
same local authority history after reservation; old, foreign-store and duplicate-bound intent
handles refuse. Successful retained cleanup can then verify the operation and close its generic
effect obligation. The source-free consumed-ID fence survives deletion and never permits replay.

`fss-onvif-metadata control reconcile-operation` completes interrupted operations from exact
retained Unsubscribe custody, including a verified successful raw outcome when final marker
publication failed. It needs neither credentials nor network access. Proof binds original owner,
preparation, physical stores and complete Create/cleanup ancestry. Acceptance/observation/verify
crash cuts resume under the same proof; terminal retries append nothing. Legacy unbound records
retain their bytes and cannot borrow an unrelated terminal receipt. Late cancellation or runtime
retirement failure preserves the terminal receipt with `verified_with_error` and a nonzero exit.

Ten native recovery regressions, native-hook/cold-owner cuts and a subprocess command workflow
were added. Independent review found and repaired cross-store intent freshness and late-receipt
loss before delivery. The combined native run passed all 17 capture-operation contracts,
61 CLI unit tests and the new cold reconciliation subprocess workflow. Three existing capture
fixtures incorrectly hashed the spool envelope as the source payload; they now use the public
verified payload reader and preserve the exact source hash and native decode assertions.
Execution of those repaired capture fixtures is pending.
This closes one capture-obligation lifecycle, without qualifying live devices or continuous
operation. See [ONVIF recovery commands](docs/onvif-metadata.md).

## Independent health retention from completed checkpoints (2026-10-29, reference)

Completed screened dwell checkpoints now expose the same independently approvable historical
health receipt as a whole-recording scan. Their exact continuation can retain it through the
existing diagnostic owner, including frozen footage, incomplete screening and zero candidates.
Cold retention reconstructs the saved bounded prefix and reports that cost separately; it
advances no source positions, republishes no checkpoint, opens no detector package and changes
no event or effect state. Fresh/partial checkpoints, wrong approvals and changed custody refuse.
Exact retries verify the original retained receipt/trace and append nothing.

The complete enclosing output is admitted before retention, with checkpoint/policy custody
reopened before retention and delivery. Screened fusion reports now preserve the independently
retainable diagnostic too; the native comparison retains exact receipt/provenance equality
while allowing the distinct one-shot and checkpoint command hints. Added subprocess contracts
exercise emitted commands, a deliberately absent detector, frozen/empty candidates, cold
health verification and non-advancing partial refusal. The combined native run passed all
31 dwell CLI contracts, 68 incremental dwell contracts and eight historical-health catalog
contracts, including the new independent completed-checkpoint retention cases.
See [completed checkpoint health retention](docs/incremental_dwell.md#retain-a-completed-checkpoints-health-diagnostic).

## Original footage for retained trained-detector events (2026-10-29, reference)

`fss-export media` now accepts current native retained package-track events. The existing
package owner reopens the exact event, reconstructs retained tracking and verifies original
detection/source custody without inference or loose model/source files. The selected import
must actually belong to that event. Export retains whole-source disclosure, unclassified and
indeterminate event semantics, exact destination approval and independent original-media read
authority. Current masks, deletion, source/provenance damage and event successors refuse.

The additive FSSEXM01 version-three profile binds the package-event provenance and retained
detection root under a distinct policy/domain; earlier native and reviewed formats retain their
bytes. Four native contracts and one real CLI workflow cover cold recovery, exact source/profile
binding, post-approval invalidation, repeat delivery and independent offline verification.
The native export contract stage passed in [the supplementary reference run](https://github.com/Dicklesworthstone/franken_surveillance_system/actions/runs/40976559961),
and all 13 media-export CLI contracts passed in [the native capture run](https://github.com/Dicklesworthstone/franken_surveillance_system/actions/runs/40977388102),
including the new cold package export and offline verifier. These are supplementary results,
not release qualification. See [original-footage export](docs/ORIGINAL_MEDIA_EXPORT.md).

## Calibrated advice from screened dwell checkpoints (2026-10-29, reference)

An already complete incremental dwell checkpoint with `--sensor-health conservative-v1` can
now produce read-only calibrated class advice through the existing fusion profile workflow.
Cold restoration reproduces the original temporal and health owners; classification, fusion
and output retain the native finding/incomplete-screen fence. Removing screening changes the
saved recipe and refuses. Partial checkpoints cannot advance inside an advice invocation.

The progress wrapper preserves separate original and cold-restoration health work. Terminal
delivery reopens the exact checkpoint graph and retained health policy before report export
and stdout, without another frame scan or checkpoint publication. Added real-process contracts
compare screened cold advice with a same-anchor whole-recording analysis, preserve exact retry
output and journal bytes, and refuse frozen-source advice or removal of the screening option.
Pinned formatting and independent source review passed; runtime tests remain unverified under
the shared build constraints described below. See [completed checkpoint advice](docs/incremental_dwell.md#calibrated-advice-from-a-completed-checkpoint).

## Retained event health through session recovery (2026-10-29, reference)

Explicit and discovered package-event supervision now apply the same source-bound historical
health constraints as direct detector supervision. Frozen or incompletely screened footage
retains its exact native rows and scores but contributes neither positive nor negative class
support. Repeated selections share one assessment and remain deduplicated.

Discovery seals each selected event's exact health interpretation, including unknown diagnostic
coverage. Cold pending-report delivery and first acknowledgement revalidate that interpretation
under current authority. New relevant findings refuse reuse while preserving the original report
for inspection or discard. Additive journal tag 9 and a distinct receipt domain retain legacy
encoding identity; selected legacy reports without health pins require reevaluation. Regression
cases cover freeze/clear/incomplete screens, unrelated diagnostics, cold replay/ACK invalidation,
publication crash cuts and pin tampering. Runtime execution remains unverified because of the
shared build environment's memory limit. See [retained event supervision](docs/RETAINED_EVENT_SUPERVISOR.md#historical-source-health).

The shared health catalog also recognizes deletion-owner-verified tombstones as successors to
their original diagnostic instead of rejecting the whole catalog after legitimate deletion.
Original diagnostic and deletion counts remain separate, deleted payloads stay unread, and an
orphan or forged tombstone still refuses. This repairs the functional deletion failure observed
in the existing privacy-generation regression; its new refusal coverage remains subject to
native test execution.

## Lost deployment journal refusal (2026-10-29, reference)

Opening a deployment now refuses to create a missing authority or effect journal over
surviving durable state. The check runs before initialization and under the publisher
lock; only a strict empty initialization skeleton can resume journal creation. This
preserves original alert idempotency and unresolved effect history through operator
recovery instead of silently treating lost history as a new deployment.

Doctor keeps publication linkage, import completeness and obligations unknown when
their journal is unavailable. Agent orientation refuses absent authority history and
marks absent effect history unknown, so follow cannot turn missing effect history into
a silence certificate. Focused regressions cover fresh-process refusal without source
mutation, exact-journal restoration, interrupted initialization, retained unpublished
custody, unknown siblings and recovery diagnostics. The implementation and tests passed
format/whitespace checks; local compilation was blocked by the shared environment
killing the existing Asupersync dependency for memory pressure. No test-pass or release
qualification claim is made for this slice. See [recovery guidance](docs/deployment_backup.md#missing-canonical-history).

## ONVIF RTP metadata reconstruction and custody (2026-10-28, reference)

The production packet owner now reconstructs uncompressed ONVIF metadata from
bounded, reordered RTP packets, using marker boundaries rather than timestamp
changes. It preserves original packet spans and preceding boundary witnesses,
and explicitly retires incomplete state after loss, deadlines, malformed or
conflicting source, truncation, cancellation and stream restart.

`fss-onvif-metadata import-rtp` retains one original `#!rtpplay1.0` file, a frozen
owner/configuration recipe, complete replay report, completed XML candidates and
accepted vendor-event/analytics projections in one immutable ledgered root.
Rejected XML and unprocessed source remain retained even when no usable document
survives. `inspect-rtp` and `verify-rtp` reconstruct the original packet source
and compare every derivative, source map, publication and ledger link without
the input file. Whole-import hold/deletion closure refuses deleted-source
rebinding. Default output withholds raw private values; selected document
inspection can expose its exact packet map and explicitly opted-in vendor values.

This advances the packet transport and retained replay portion of FSS-046.
Live RTSP metadata-track negotiation/acquisition, continuous recovery, cross-frame
tracking and physical-device/Profile M qualification remain open. Existing XML
and PullPoint generations remain unchanged. See the
[recorded RTP operator workflow](docs/onvif-metadata.md#import-recorded-rtp-metadata).

## Source-retained reconnect recovery (2026-10-19, reference)

`fss-capture-rtsp reconnect --recover yes` and `--recover index` now accept the
original source-retention options. A separate approval binds the exact observed
recording archive, independent work journal and complete datagram source chain
for every original attempt. All journal minima pass before original source reads;
all selected native work and original RTP byte/time witnesses pass before the
first media restoration. Source owners remain locked throughout the operation,
and custody is checked again before restoration and catalog publication.

Optional `--minimum-source-pins` binds independently saved original-attempt source
prefixes by exact datagram count, payload bytes and head. Missing/partial stores,
corrupt newer source, unmatched packets and replaced roots refuse. All three
unobserved stores remain unknown. Repeated checks share the original per-attempt
source work ceiling. Recovery creates no camera connection or source writes and
uses the existing native AVC/HEVC recovery and publication owners.

The focused capture binary contracts cover exact retries, independent minima,
source-only boundary packets, corruption, owner locks, output-cut revalidation,
and cumulative work/cancellation. See [the operator workflow](docs/rtsp_source_recovery.md).
This closes the source-retention recovery refusal; it does not authenticate
cameras, recover continuous coverage or qualify physical devices and release gates.

## Durable multipart restart recovery (2026-10-20, reference)

The authority-owned uploader can now attach a bounded `FileUploadJournal` before
its first provider operation. Canonical checkpoints retain the original intent,
complete chunk plan, manifest root, provider identity, first dispatched part
hashes, confirmed receipts, uncertainty, original authority/deadline, cumulative
consumption, narrowed grants, cancellation and local settlement evidence.
Every dispatch and dynamic framing/response charge reaches the journal before
provider I/O; acknowledged outcomes reach it before success is reported.

Cold recovery validates the entire linked history against an independently saved
minimum pin and the caller's original expected intent. A fresh caller-owned child
reserves only the remaining allowance. Historical costs never become refundable
or spendable again, changed part bytes refuse, and an uncertain provider effect
requires reconciliation before retry. Terminal and indeterminate records precede
canonical closure/refund, so a blocked local finalization can resume without
repeating a provider effect.

The file backend uses the existing explicit spool I/O capability and exclusive
lock, rehashes canonical records, rejects forks/gaps/corruption and semantic
rewinds, bounds storage and read work, and retains torn staging without admitting
it. Any ambiguous append blocks further effects until cold reopen. Directory and
lock identities are checked on supported Unix filesystems. Pins are commitments
to known history, not provider authentication or detection of unpinned newer loss.

This supplies the missing persist-intent-before-dispatch and restart boundary in
FSS-064. Native S3 transport, provider qualification, byte encryption, independent
retrievability and the aggregate release gates remain separate work. Existing
in-memory APIs remain available. See [owned multipart uploads](docs/OWNED_ARCHIVE_UPLOADS.md)
for the attachment, independent pin, recovery and durable revocation contracts.

The pinned nightly passed all 50 focused multipart/uploader/restart contracts,
including 17 new cold-reopen and filesystem-fault tests. The complete object
crate passed 337 tests with one existing permission test ignored because it
requires an unprivileged process. Tests include actual after-effect crashes,
lost acknowledgements, dynamic budget charges through repeated restarts, corrupt
and forked records, owner replacement, tightened deadlines, persistence refusal,
and completion/indeterminate finalization without provider replay or double refund.

The follow-on durable cancellation API persists a stop request before live runtime
cancellation or a successful acknowledgment. It retains the pending owner and
reservation, blocks new source/provider work across restart, and preserves abort,
reconciliation, indeterminate settlement and known terminal receipts. Five further
contracts cover the committed-record-before-live-mutation cut, persistence refusal,
Prepared/Uploading/Uncertain owners, exact retries and durable publication-grant
revocation; the final focused run passed all 55 tests, including 22 durable contracts.
The supplementary reference workflow executes these restart contracts alongside
the existing multipart and uploader tests.

Further recovery now durably retains accepted later times, narrowed deadlines and
revoked grants before a fresh owner can escape. File journals preflight room for
provider acknowledgements and local terminal/follow-up records, while known
terminal recovery can use its reserved final slot and already durable settlement
can close without another append. New v2 records bind the original path/root/lock;
copied, renamed or lock-replaced journals refuse. V1 history stays readable and
requires explicit original-authority namespace adoption before writes.
`fss-archive upload-inspect` provides a bounded, metered, read-only status projection
from the complete verified history and an independent minimum pin. It retains
unknown outcomes, cancellation, expiry and indeterminate follow-up references while
excluding private provider tokens and notes. It performs no provider operation and
makes no independent retrievability claim.
The follow-on pinned validation passed all 73 focused object contracts and five
fresh-process archive inspection tests against the normal production binary.

## Multipart unresolved-outcome recovery (2026-10-20, reference)

The authority-owned multipart uploader now supports explicit local settlement of
an uncertain upload when provider reconciliation remains unavailable or its
bounded allowance is exhausted. `settle_indeterminate` retains a typed receipt
binding the original intent, actual child region and obligation, uncertain
operation, bounded operator note and independent follow-up reference. The
canonical obligation remains `Indeterminate`, with its exact reconciliation note;
the receipt never claims provider completion, abort or rollback.

Local finalization failures retain that receipt for an exact retry. Recording the
unresolved settlement disables further provider calls immediately. Successful
child closure returns only unused allowance to its original parent, while every
attempted request and byte remains charged. Changed notes or references refuse.
The caller must preserve the receipt and arrange independent provider follow-up.
Without an attached durable upload journal this remains an in-memory boundary;
the optional restart path above persists the receipt before local closure.

Every staged source or transport boundary also checks the original obligation and
reconciliation state. Altered obligations cannot authorize additional publication.
Lifecycle timestamps and the latest observed transport clock bound subsequent
work, including a later timestamp at which a transport checkpoint refused.
Prepared local aborts bind the same operation and owner as initiated sessions.
See [owned multipart uploads](docs/OWNED_ARCHIVE_UPLOADS.md).

The pinned nightly passed all 33 focused uploader/multipart tests, including 12
new regressions. The complete `fss-object --all-targets --all-features` suite
passed 320 tests with one existing ignored test. Runtime effect, RTSP capture,
native dwell and agent rehearsal checks also passed in this session; these do
not replace provider qualification or crash-persistence work.

## Runtime effect evidence and recovery (2026-10-20, reference)

`fss-runtime::EffectCoordinator` retains a canonical `fss-core::EffectJournal`
and the original preparation bindings independently of caller handles. Preparation
binds the operation, idempotency key, request and precondition digests, obligation,
terminal predicate, authority, owner region, resource, fence and registered
prepare/commit grant pair. Exact preparation retries recover an inert handle;
only the first successfully approved commit issues a dispatch permit. Dropping a
handle cannot erase the receipt, authorize another dispatch or discharge an
outstanding obligation.

Adapter acceptance remains distinct from observation. Verification requires the
same evidence digest recorded by observation; failure requires evidence and a
reason, and cancellation uses the core cancellation-proof binding. A recovered
inert handle can reconcile canonical state without regaining dispatch authority.
Terminal settlement validates a candidate journal before resolving the matching
region obligation, preserving state and caller tokens when authority, proof or
region checks refuse. Indeterminate outcomes retain reconciliation provenance.

The authority, lifecycle and effect-proof contract suites exercise duplicate
requests, exact approval and precondition mismatches, all six registered effect
families, wrong owner/tree/lease boundaries, dropped handles, proof mismatches,
terminal retries and reconciliation after uncertainty. This coordinator is bounded
to 4,096 retained operations in memory; it does not provide crash-persistent effect
storage, authenticate adapter evidence or replace the existing durable effect
owners. The pinned nightly passed all 117 runtime tests with `cargo test --locked --offline -p fss-runtime --all-targets --all-features`, including 63 tests in the affected contract suites. Repository qualification and native DSR receipts remain release authority.

## Runtime authority core (2026-10-18, reference)

`fss-runtime` is enrolled as the program's runtime/authority core: `AuthorityCx`
composes asupersync's detached `Cx<cap::None>` with `fss-core`'s `RegionTree`
with explicit construction everywhere and no ambient access. Scope-down enforces
kind legality (`Process → Property → …`) and narrowing-only authority (child
`trace_id` is inherited; budget widening is a typed refusal). Cancellation is the
four-valued import vocabulary (Completed / Drained / Failed / Indeterminate),
idempotent, never rewinds, and cascades through the scope chain. Obligations are
owned by the region tree (`register_obligation`/`resolve_obligation` per region,
with Indeterminate resolutions requiring durable reconciliation notes); the
runtime crate supplies only the constructor and the leak-oracle facade mapping
`ObligationTerminal` onto `ObligationState`. The typed `Budget` ledger refuses
overdrafts and never clamps silently.

Verified by a 27-test contract suite (`crates/fss-runtime/tests/runtime_contract.rs`)
and a deterministic end-to-end script (`examples/authority_lifecycle.rs`,
`RCH_SHIM_LOCAL_IDE=1 cargo run -p fss-runtime --example authority_lifecycle`)
emitting one bounded structured JSONL transition per step, terminating in
`Completed` with zero leaked obligations. Capability grants and resource scopes (FSS-025),
leases/epochs/fencing (FSS-026), the two-phase effect coordinator (FSS-027),
the deterministic crash/cancellation cut-point harness (FSS-030), and TLA+
models for root-last publication (FSS-029) and effect idempotency (FSS-028,
`proofs/tla/`, TLC-checked with negative controls) have since landed.
Laboratory schedule control (FSS-024) and the INT-AS-001 / TEST-SCHEDULE-001 /
GATE-020 qualification bundle remain open under the runtime epic's sibling
beads.

## Native HEVC capture operator workflow (2026-10-12, reference)

`fss-capture-rtsp --codec hevc` now carries one owner-approved camera session through
selected-SDP configuration, native HEVC collection, protected archive publication and
immutable catalog reporting. Codec-specific configuration, reconstruction, assembly and
source-witness limits participate in the pure approval. Default or explicit AVC retains
its established plan and decode-clock identity; switching to HEVC requires its own approval
and selects only native HEVC recording, archive and recovery verifiers.

The operator driver supports the existing scoped Digest credential/entropy lease, validates
fixed 90 kHz cadence, and starts final storage draining before the final window's checkpoint.
It distinguishes source-only boundary witnesses, released active buffers, unpublished tails,
confirmed recovery work and normal durable samples. Early source termination remains a
failing shortfall even when its source-closed prefix is importable. Physical TCP EOF remains
a separate observation from HEVC end-of-bitstream or explicit owner stop.

Real-process contracts cover exact codec approvals, selected-SDP refusal before SETUP,
authenticated capture without retained secrets, one- and two-window source custody,
unverified tails, cadence refusal, catalog import and cold native pixel decode with the
original capture archive offline. Five independent recovery-command contracts cover the
operator's cold work/pin path. See [the complete capture workflow](docs/rtsp_capture_cli.md)
and [retained HEVC import](docs/rtsp_recording_import.md). This closes a reference workflow
gap; reconnect, arbitrary HEVC profiles/timing and camera/field qualification remain open.

## Native selected-SDP HEVC live archiving (2026-10-12, reference)

`JournaledLiveHevcArchive` connects the native TCP/Digest session, HEVC picture capture,
bounded recording collector and independently journaled archive writer. It validates the
exact expected H265 payload and one coherent VPS/SPS/PPS tuple from the selected SDP before
SETUP or PLAY. Source timing remains explicit, configuration limits apply before collection,
and real picture-boundary packets remain part of the original source closure.

Storage pauses input. An explicit final stop closes TCP before the admitted window's first
checkpoint; actual EOF starts final draining as soon as the complete prefix is sealed.
Both paths drain already-owned media under independent publication limits after the live
network lease expires or is revoked. Live revocation still refuses new input and preserves
its original pending work. Actual EOF and owner stop retain different completion causes;
markers, local stop and EOF never manufacture a complete HEVC picture.

Native loopback contracts cover these ownership transitions, selected-description refusal,
an unverified lone-IDR tail, protected work restoration and authentication challenges before
automatic credential use. The reference path remains a bounded single plaintext session;
reconnect, deployment-camera compatibility and field qualification remain open.

## Protected HEVC archive work and cold restoration (2026-10-12, reference)

Native HEVC recordings now pass through the same bounded source-first, root-last work
protection and independently synchronized pin journal as AVC. Concrete HEVC writer and
journal types select sealed HEVC recording/catalog verifiers and distinct work, retirement
and journal domains; existing AVC bytes and routes remain unchanged. Candidate metadata
commits before pending footage, confirmation commits before a normal window or catalog,
and every failure returns the original pending media and exact recovery references.

Storage-only restoration reopens the independently retained candidate, replays original RTP
through native HEVC verification, and restores only the original pending window/page slots.
Lost work or restoration acknowledgements keep their original identities. Missing or damaged
newer work cannot fall back to an older confirmation; bounds, cancellation and a changed
journal tip fence progression. Picture-boundary witness packets remain source-only where
appropriate, including when adjacent windows share a witness without sharing media samples.

The operator commands `fss-archive inspect-work`, `restore-work`, `inspect-pins` and
`restore-pins` accept an explicit `--codec hevc`. Their typed recovery path preserves the
original pending slots and minimum journal anchor, supports exact lost-reply retries, and
refuses damaged originals or cross-codec substitution before confirmation. Omitting the codec
keeps the established AVC command and report behavior. Pin inspection remains metadata-only
and can inspect independent protection while the media archive is offline.

Native contracts cover both durability barriers, cold pixel decode, exact restoration retry,
confirmation-budget exhaustion, cross-codec refusal, damaged originals and protected-tip
fencing. This advances the reference acquisition/HEVC slices of FSS-047, FSS-048 and FSS-114;
camera compatibility, reconnect, field continuity and full media qualification remain open.

## Geometry support for whole-recording corroboration (2026-10-12, reference)

`fss-event corroborate --stream-corroborate` accepts explicit poses, exact site calibration,
scene meshes and visibility settings across both complete native recordings. Owner homographies
remain the actual observation projection. The optional geometry owner checks decoded dimensions,
native pose/homography consistency, current privacy, frustum/mesh visibility, calibrated pose
perturbations and the full camera covariance guard. Unsupported observations stay in the
inventory with explicit dispositions but cannot support cross-camera association. Work ceilings
span all zones of each camera rather than replenishing per zone.

Shared calibration and scene packages become declared common causes under the existing
witnessed-activity/`Hold` policy. Exact camera parameter bits, generations and adoption receipts
are bound into a canonical recipe. Adoption changes, including newly adopting an owner-asserted
camera or moving a sensor to another camera, invalidate the old analysis/approval basis.
Calibration/scene archives and native geometry receipts become camera-root custody children;
publication checks current adoption and cannot repair a completed event's missing custody from
loose files. Cold inspection restores archives and recomputes support under current authority;
explicit verification additionally reruns both original pixel scans.

The extension composes with whole-recording trained annotations and historical health screening.
With no geometry options, prior recipe/report/event identities remain unchanged. Sampling and
covariance guards are conditional support checks, not physical calibration currency, calibrated
threat probabilities, detection recall or absence evidence. Broad site/field calibration and
fusion qualification remain open. See [the geometry workflow](docs/long_recording_corroboration.md)
and [cold retained-event verification](docs/long_event_replay.md).

The [pinned native feature run](https://github.com/Dicklesworthstone/franken_surveillance_system/actions/runs/38189039297)
passed all eight geometry process contracts, including covariance-based support withdrawal and
combined trained-detector/health/geometry publication followed by cold replay. Existing stream
corroboration (8), trained-detector (5), historical-health corroboration (4), cold-event CLI (6),
and native long-corroboration/watch/replay (48) checks also passed, along with capture/event CLI
Clippy. That run separately exposed a catalog deletion test's incorrect local-tombstone assertion;
its follow-up checks the authoritative deletion index and retained-read refusal. These are
supplementary native fixture results, not a camera, site-calibration or release qualification.

## Scoped Digest authentication for native RTSP capture (2026-10-12, reference)

`fss-capture-rtsp` can now capture from an owner-authorized Digest camera using an
explicit private credential-file reference and exact realm. The pure plan binds the
credential path, authentication policy, Linux secret/entropy backends and their bounds;
preview never opens the file. Approved execution validates the bounded two-record file
before creating either archive destination or connecting. Its identity, permissions,
size and change timestamps remain a live lease at every TCP authorization checkpoint.
Replacing, editing, removing or exposing the file stops subsequent network progress.

The existing native authentication state machine now owns challenge responses and all
subsequent signed requests, including keepalive. SHA-256/SHA-256-sess with `qop=auth`
are the default; MD5 and no-qop require separate explicit legacy opt-ins. Linux's verified
random device supplies fresh 128-bit cnonces. Wrong realms, replay, downgrade and
exhausted retries refuse. Structured reports retain counts and refusal categories,
without credentials, Authorization headers or challenge text in reports or recordings.

This is an operator-facing reference slice of FSS-047. It preserves original-RTP custody,
independent pin barriers, import and cold native decode. The optional secret/entropy
backend is Linux-only. Plaintext transport, unauthenticated server identity, bounded
single-session operation and the current approved blocking-I/O reference boundary remain
explicit; camera qualification, reconnect/fallback and the broad adapter bead remain open.
Validation passed 30 capture unit cases and 14 real-process cases on pinned
`nightly-2026-08-31`, locked offline dependencies and debug assertions. The process
fixtures independently verify SHA-256/SHA-256-sess responses and exercise fresh/stale
nonces, revocation, replay/downgrade/retry refusal, secret-free retained custody and
capture → import → cold native decode. The exact published increment also passed the
supplementary [RTSP smoke run](https://github.com/Dicklesworthstone/franken_surveillance_system/actions/runs/38187584523):
109 native tests across capture, AVC/HEVC recording, payload selection and catalog custody,
plus feature formatting and capture CLI Clippy. See [capture authentication and its limits](docs/rtsp_capture_cli.md).

## Native RTSP/AVC capture operator command (2026-10-11, reference)

`fss-capture-rtsp` composes the native live recording and journaled archive owners into a
bounded camera-to-retained-import path. A pure preview binds the route, source generation,
timing assumptions, new archive and independent pin-journal destinations, all native ceilings
and requested picture count. Approved execution sequences DESCRIBE, SETUP, PLAY and keepalive
on one literal-IP plaintext TCP session. Authentication challenges without explicit Digest
authority, cadence drift, source changes and exhausted bounds refuse explicitly. The owner-selected payload is carried
into live DESCRIBE selection and packet collection; multiple AVC offers do not pick an
implicit alternative. Each durable catalog row exposes its exact source, slot/root and
decode clock for complete-page retained import and whole-recording analysis.

Selected original RTP and its native remux mapping reach source-verified, root-last recording
windows; independent pin synchronization precedes work-publication acknowledgement.
The final sealed window's admission closes the socket and starts the reserved storage-drain
allowance before checkpoint, window and catalog publication, without fabricating EOF. Early EOF remains incomplete even when its complete prefix is importable. Protocol
faults and unpublished tails retain distinct accounting and recovery references. Canonical
parent checks reject aliased or nested archive/journal destinations before creation.

Parser/approval and timing tests accompany real-process loopback capture → import → cold
native decode contracts, including stale approval, secret-free authentication refusal,
early EOF, malformed media, wrong cadence, symlink-parent separation, exact payload selection
and multi-window catalog import. Pinned native checks have passed 22 capture unit cases,
12 live-recording cases and seven plain/Digest payload-selection cases. Catalog composition
renumbers only the derived MP4 fragment sequence fields; every original window remains
unchanged, and cold proof replay applies the same deterministic composition. The focused
supplementary GitHub smoke check includes both process and catalog regressions; this is not
a production-camera or release qualification. See [the capture workflow](docs/rtsp_capture_cli.md).

## Retained historical sensor-health diagnostics (2026-10-11, reference)

Whole-recording corroboration now exposes independent diagnostics for both cameras through
`historical_health`. One exact `--retain-health` approval retains only its selected camera,
even with zero ground entries/pairs or health-blocked publication. Camera labels resolve by
source import identity. A fully refused camera can retain its zero-screened, incomplete result
under the explicit decode-refusal option, with requested-hint scope and no association samples.
Cold verification reproduces the selected raw masked scan independently of trained event
annotations. Ground association, shared-cause declarations and event approvals retain their
existing owners; a later clear camera receipt cannot replace the earlier camera's findings.

The corroboration extension passed 39 focused native tests under the same pinned Linux
profile: new per-camera process contracts (4), existing streaming corroboration CLI (8),
trained-detector CLI (5), single-camera historical-health CLI (6), and whole-recording
corroboration contracts (16). Coverage includes exact emitted commands, independent retries,
stale recipe/approval refusal, zero-pair and zero-screened-frame retention, native cold replay,
and unchanged event-publication gates. Camera summaries and nested receipts are checked
against their exact source identities and frame counts.

Screened whole-recording watch and dwell reports now offer an independent `--retain-health`
approval. A recording can retain its diagnosis when there is no event candidate or when a
health finding blocks event publication. The canonical receipt binds original source custody,
capture assumptions, the exact native scan and decoder/read limits, privacy generation,
bounded finding runs, trace identity and actual work. Root-last retention revalidates source
and privacy before the final diagnostic commit; exact retries preserve the original anchor.
All-refused screened ranges remain explicit incomplete diagnostics with zero screened frames
and a labeled source-capsule-hint fallback, never a fabricated screened interval.

`fss-event health read` checks retained diagnostic metadata after restart without reading media
or trace payloads. `health verify` separately admits native execution against exact receipt
and provenance pins, reruns the retained masked scan and compares the complete receipt and
trace. Current privacy changes, deleted/damaged selected custody, exhausted bounds and
divergence refuse. The default CLI admission covers both native-library and watch-CLI producer
profiles, while explicit smaller ceilings refuse the original recipe without rewriting it.

Normal operator/agent orientation exposes literal historical results and exact proof handles;
meaningful changes classify them as `SensorHealth`. A later `no_findings` receipt cannot clear
an earlier suspicion. Current deletion fences bytes even in historical reads and remains a
visible custody transition for sensor-health subscribers. Complete expansion inventories
respect the existing 256-handle schema bound instead of truncating diagnostics or emitting
an invalid response. Event, coverage, current tamper and alert authority are unchanged.

Eighty-two focused native tests passed on Linux x86_64 with pinned `nightly-2026-08-31`,
locked offline dependencies and debug assertions: historical retention/projection (12),
additional meaningful-delta and expansion-bound cases (2), new real-process CLI (6),
existing health-gated CLI (6), watch-entry CLI (8), whole-recording watch (16),
whole-recording corroboration (16), and cold native event replay (16). These cover quiet and
all-refused recordings, exact retries, privacy changes, damaged custody, graph-complete
deletion, cancellation, old canonical replay identities and the unchanged Pulse budget.

The additional agent-surface run at `3348842` (run `41655137973`, job `125983315450`)
passed native frozen/incomplete refusal, post-preparation refusal with explicit cancellation,
and carried-forward privacy support. Two fixtures reached valid refusals but expected the wrong
contract: unrelated canonical writes made the original event receipt stale, and damaged diagnostic
custody prevented constructing an admitted agent envelope. The corrected fixtures preserve both
refusals, require read-only source-health checks, explicitly publish unchanged native support in a
successor event before dispatch, and validate the strict pre-admission execution diagnostic with
unchanged authority, effect and session journals. Their native rerun remains pending.

This is a retained reference slice of NS-3 / DOC-059. Live outage supervision, physical camera
movement attribution, authorized restoration and measured field accuracy remain open.
See [the operator workflow and limits](docs/historical_sensor_health.md).

## Current-format core deployment recovery (2026-10-11, reference, focused native tests passed)

`fss-backup plan/create/inspect/restore` adds bounded recovery for exact local deployment
originals. A separately pinned canonical manifest retains full deployment limits, both
journals, spool objects including valid unreferenced records, publication roots and
tombstones. Native owners check custody, linkage, hold history and deletion state. Dirty
staging, partial journals/deletions, denied originals still present, unsafe links, changed
pins, existing destinations and unsupported populated stores refuse. Independent agent
state is explicitly outside this profile and cannot be silently omitted.

Bundles remain inert. Restore preserves the historical authority prefix and exact effect
journal, creates fresh physical store identities, and appends an irreversible alert-effect
fence before LAYOUT activation. Saved or rehydrated preparations cannot dispatch from the
copy or acquire a false terminal cancellation merely because they were Prepared at capture.
Pending obligations remain unresolved. Original-read and destination-retention grants are
separate from the execution context and remain live throughout bounded transfer.

This is `reference-core-local-v1`, with no implicit schema migration, populated agent-store
recovery, external archive/secret-store backup, unfence, automatic reconciliation or failover.
The scope and commands are in [deployment recovery](docs/deployment_backup.md).
Fifty-six focused native tests passed on Linux x86_64 with pinned `nightly-2026-08-31`
and locked, offline dependencies: backup contracts (11), real-process CLI (4), alert
recovery (15), injected destination-parent replacement (1), existing holds (7), retention
deadlines (5), and deployment contracts (13). These exercise exact custom-capacity
roundtrips, source-side dispatch after capture, saved-plan and webhook fencing, live
revocation, cancellation, invalid hold history and deletion denial. Create/restore writers
support Linux x86_64 and aarch64; this run qualifies only the exercised reference/process
paths, without a broad FSS-035 or release qualification claim.

## Explicit forensic explanation budgets (2026-10-11, reference, focused native tests passed)

`fss explain` accepts `--view forensic` and an exact `--budget-tokens` under registered view
limits. It can serve complete support and checked-custody explanations which cannot fit the
compact 1800-token view, while retaining that default and refusing explicit smaller caps
without widening or truncating them. Orientation, support and custody share the requested
semantic allowance; errors retain the requested view and cap. Combined graph work and all
counterevidence remain bounded and visible. Thirty-eight focused native tests passed on
pinned `nightly-2026-08-31`, including exact aggregate admission, one-token-short refusal,
unchanged compact behavior, custody fault preservation and existing parser/schema contracts.
See [the explanation workflow](docs/AGENT_EVIDENCE_EXPLANATION.md).

## Trained detector evidence for whole-recording corroboration (2026-10-11, reference)

`fss-event corroborate --stream-corroborate` now accepts an exact trained detector package and
annotates ground entries from both complete native recordings, including entries after frame
128. Ground entry and following actual matches are selected within the same camera/epoch/local
track. The RGB engine shares one inference allowance and one detection-head work budget across
both cameras; admitted refusals consume their slot. Per-camera source, JPEG and pixel bounds
span foreground and RGB passes. Reports distinguish selections admitted, pipeline attempts,
completed model/head results, refusals and work consumed.

Publication retains the full archive, exact component and ground-selection recipes, both
outcomes, shared-budget counters and all source/class associations. Cold inspection checks the
two ground observations, selected-pair class lists, complete camera closures and common-cause
policy. Explicit native verification reruns both recordings and the retained model after loose
sources and the model file are gone. Same-camera capsule substitution, missing class/model
custody and inconsistent global accounting are refused. Watch and corroboration readers also
bind entry capture intervals to their exact source capsules. Model-free canonical identities remain
unchanged. Class results stay uncalibrated annotations in provenance; they add no policy votes,
independent domains, event classifications, probability calibration, absence or alert authority.
See [the two-camera workflow](docs/long_recording_corroboration.md) and
[cold recovery](docs/long_event_replay.md).

Validation: 80 distinct focused native tests passed on pinned `nightly-2026-08-31` with
locked, offline dependencies: `long_watch_contract` (16), `long_corroboration_contract` (16),
`corroborate_stream_detector_cli` (5), `ingest::long_event_replay::tests` (16),
`corroborate_stream_cli` (8), the upstream `evidence_availability_contract` (11), and
`fss-event`'s `replay::tests` (8). The reference and CLI crates also rebuilt successfully
against the combined main tree after the additive upstream evidence-availability API arrived.
The cold group retains all five exact legacy identity pins and exercises fully rehashed source
capsule/capture substitutions, shared head work consumed before refusal, current privacy,
cancellation and missing model/class custody. These are focused reference and CLI results;
whole-workspace, deployment-quality and release qualification remain open.

## Trained detector evidence for whole recordings (2026-10-10, reference)

`fss-event watch --stream-watch` now accepts the explicit digest-pinned detector package and
shared inference allowance already available to short watch. It keeps native foreground and
tracking state across the complete bounded recording, selects confirmed entries and later
actual matches, then runs a bounded masked-RGB pass for MJPEG, AVC and HEVC. Entries after
frame 128 can receive native trained class evidence without splitting the recording or
resetting the tracker. Predictions, source gaps and different tracker epochs cannot supply
matching class evidence. Source bytes, JPEG work and pixels are accounted across both passes;
the inference allowance never replenishes per entry or frame.

Publication retains the exact model archive, canonical execution recipe, bounded outcome and
all class associations in the shared evidence closure. Cold `fss-event read` verifies their
custody and exact frame-to-capsule bindings; explicit `fss-event verify` reloads the retained
model and reruns the original native computation without the loose model file. The recipe
pins the package, model, threshold, backend generation, RGB decoders and complete original
resource settings. A changed recipe or source/privacy generation invalidates the approval.

Pipeline attempts and completed model-plus-head results are reported separately, including
explicit model-stage or head refusals. The evidence remains uncalibrated and same-sensor:
events stay unclassified, indeterminate, probability `[0,1]` and Hold. This adds neither an
absence certificate nor alert authority. Existing model-free watch publications retain their
bytes and historical replay semantics. See [the workflow and bounds](docs/long_recording_watch.md)
and [retained-model replay](docs/long_event_replay.md).

Focused native validation on the pinned toolchain passes all 58 selected tests: 16
whole-recording reference contracts, 31 CLI regressions and 11 cold replay library cases.
They include native YOLOX execution, MJPEG/AVC/HEVC, exact
publication/retry, cold replay after loose model removal, missing retained-package refusal,
complete recipe recovery, same-camera capsule substitution refusal, privacy, both cancellation
owners and aggregate budgets. These
fixture results establish the implemented workflow, without production or detection-quality
qualification.

## Source-preserving RTSP recording import (2026-10-10, reference, focused native tests passed)

`fss-import-rtsp` closes the gap between native RTSP recording custody and retained media
analysis for AVC and HEVC. An exact owner-approved window slot/root/scope is replay-verified
through its packet-to-NAL-to-MP4 mapping, then imported with the original recording root,
RTP source pack, index, initialization, fragment and canonical origin proof in destination
custody. Existing decode, motion, watch and corroboration consume its ordinary retained import
identity and verify the original ancestry, including decoder parameter reads. Completed
destination analysis works with the capture archive offline. Exact import retries still verify
the selected archive and reconcile partial/completed publication without duplicate authority.

Native MP4 presentation offsets, including composition reordering, are preserved. Absolute
capture origin/uncertainty is optional and explicitly an operator assumption; absent origin
remains unknown. Current sensor privacy, independent original/media limits, bounded source
caches and deletion closure remain enforced. Per-read exact chunk bounds are checked before
allocation. This command opens no network connection and creates no event or alert authority.

Focused validation now passes on pinned `nightly-2026-08-31`: ten native RTSP contracts,
two spool-bound tests, one retained chunk-bound unit test, five CLI parser tests and three
real-binary CLI tests (21 total). They include both codecs, offline decode, cold retry, damage,
scope/budget refusal, masks, timestamp overflow and interrupted publication. Native testing
exposed missing trait imports and a refusal-path defect: constructing destination authority
created its directory before rejecting a missing archive. The importer now checks required
source directories and canonical destination separation under the approved authority first;
missing-source and overlapping/invalid destination refusals leave the destination absent.
These focused tests do not provide camera, release or full-workspace qualification.
See [the importer workflow](docs/rtsp_recording_import.md).

## Cold whole-recording event recovery (2026-10-10, reference, focused native tests passed)

Published `event:long-watch:` and `event:long-corroborated:` candidates now have a cold
`fss-event read` path and an explicit `fss-event verify` path. Inspection verifies the current
revision, provenance/analysis closure, all selected source capsules and current privacy without
running perception. Its JSON provides exact revision/provenance pins and a verification command.
Verification decodes retained MJPEG/H.264/H.265 and reruns the complete native computation,
comparing both full camera analyses and the committed candidate. Shared causes, source gaps,
capture assumptions and optional health screening retain their original semantics. Both paths
append no authority or effects and refuse reviewed successors rather than relabelling them.

Corroboration restores the full retained canonical owner recipe. Historical long-watch restores
its semantic settings and five retained aggregate budgets, with explicitly current bounded
codec/read ceilings for fields that were not saved. No old identity or stored format changes.
The new reference tests include cold native inter-coded replay, late entries, privacy/source
failure, subranges, cancellation, shared causes and a self-consistent forged trace that only
actual native execution rejects. New CLI tests exercise exact generated commands and exports.
Focused native validation now passes on pinned `nightly-2026-08-31`: ten reference tests,
eight CLI parser/output tests and six real-binary integration tests (24 total). This includes
actual retained MJPEG/AVC/HEVC replay and two-camera corroboration. A missing `CanonicalDecode`
trait import found by compilation was repaired. The original authoring environment outage is
resolved for these tests; full qualification, Clippy and a workspace-wide formatting run are
not claimed. See [the command and bounds](docs/long_event_replay.md).

## Acquisition continuity recovery (2026-10-10, reference, unqualified)

`fss-jsiq8`: core acquisition sessions can recover the same stream generation after an explicitly
accounted degraded sequence window. An additive canonical `WindowedDegradationEvidence` binds
the complete request, exact preceding witness, unavailable sequence span and unchanged v1
degradation evidence. Consecutive gaps remain recorded; only the immediately following clean
window can verify. Request replay, changed custody, overlapping/skipped spans and sequence
overflow are refused before mutation, including through indeterminate-state reconciliation.
The recorded RTP driver now emits and retains these wrappers, allowing clean packet/NAL windows
after loss or jitter to verify without inventing a new stream generation. Its 21 native contract
tests cover exact replay and permanent exclusion of the earlier gaps; core validation passed
1,230 tests, 22 doctests and all-target Clippy with warnings denied. The RTP E2E runner remains
unexecuted because its required `rch` command is unavailable.

The old interval-free absence API stays refused after a gap. A new scoped check returns the
current continuity witness only for a contained generation/sequence/PTS scope and an independently
certifying coverage witness; it makes no time-only or clock-continuity claim. Recorded RTP's
estimated-clock coverage remains uncertified. See [the recovery contract and
limits](docs/ACQUISITION_CONTINUITY_RECOVERY.md).

## Graph intelligence, evidence fusion and score calibration (2026-10-07, reference, unqualified)

- **Certified graph families (WP-170):** 15 of the 27 registered graph algorithms are now
  implemented (`fss-graph-algorithms`): `ALG-BRIDGE-001` plus SCC/condensation, topological
  order with CPM critical path, dominators/post-dominators, lexicographic shortest paths and
  multi-source distance, certified max-flow/min-cut (arc cut or minimum-weight node failure set),
  Gomory-Hu (Gusfield) tree, min-cost flow certified by the no-negative-cycle condition, Hungarian
  assignment self-certified by duality with an exact lexicographic tie-break, Murty k-best
  assignments, Kruskal spanning forest, Yen k-shortest diverse paths, exact integer-interval
  temporal reachability (`reachable` / `temporally_infeasible` / `no_path`) and offline dynamic
  connectivity. Every run is budgeted, bound-checked and witness-carrying, and each family is
  certified against an independent brute-force oracle on thousands of seeded inputs. Projections
  are caller-built: no retained-record builder exists yet for the plan, evidence, failure,
  track or archive projections, and no `INT-FNX-001` differential or qualification lane exists.
- **Evidence fusion (`fss-fusion`, fss-x4a.16.9):** deterministic reference fusion over integer
  log-odds intervals with common-cause dependency clusters. Producing-sensor identity is
  intrinsic, so repeated frames cannot become independent support by omitting domain labels.
  The cluster hull models one admissible member per dependency cluster; it is not a bound on
  arbitrary dependent joint evidence. Certified rejection requires complete coverage and
  nonempty calibrated evidence without excluded, uncalibrated or conflicted inputs. Urgent
  single-domain alerts also require calibrated support. Sequential-v2 binds these semantics,
  bounded decisions and leave-one-cluster-out counterfactuals into implementation-specific
  query/decision identities. See [the reference model and limits](docs/FUSION_REFERENCE.md).
- **Score calibration:** `fss-evaluate --calibration-bins` turns an evaluation's true/false
  positives into a digest-bound per-bin likelihood calibration (exact integer Wilson bounds
  and bounded log10 conversion). `fss-fuse` accepts up to sixteen `--calibration` artifacts,
  rebuilds them from their counts and requires every raw score to name its exact generation
  and digest. One artifact cannot corroborate itself; ambiguous priors and conflicting
  generations are refused. Exact raw scores and selected prior identity remain separately
  digest-bound even when their numerical intervals coincide. See the
  [input migration and provenance contract](docs/FUSION_CALIBRATION.md).
  All eight native calibration-adapter CLI regressions pass on the pinned Rust toolchain. No detector
  has a measured deployment calibration. Calibrated fusion is wired into `fss-event watch` and
  `fss-event corroborate` as digest-pinned, read-only advice: it names the exact detector package and
  fusion profile and never changes the native approval or report.
## Media, perception and I/O added since 2026-09-03 (reference, unqualified)

All of this is tested only on generated fixtures (FFmpeg `testsrc` encodes, procedural JPEGs,
synthetic scenes). None of it has been measured on real camera footage.

Separately, the owner-authorized vendor lanes (2026-10-07/09) carry live-LAN evidence rather than
fixture-only proof: the TUTK/IOTC NEW-protocol lane for Wyze-class cameras (wire, cryptography,
session, ingest adapter) is live-proven against owner devices; and the Tuya 3.4/3.5 lane for the
AOSU homebase fleet now has a first-party `fss-tuya` crate (55AA/6699 framing, AES-128-ECB/GCM,
HMAC-SHA256 session negotiation, oracle byte-exact vectors), a deterministic homebase simulator,
a sans-IO client, and the ingest/event-semantics mapper with battery/event-driven coverage
honesty, all differentially tested client-versus-simulator (32/32 + 7/7 green). The AOSU live
session remains blocked on the owner local_key (NEG-003); the Yi IPC is ONVIF-gated behind
one-time vendor-app provisioning (NEG-006) with the yi-hack owner-flash path documented.

- **Ingest and capture:** file import with custody for Annex-B/MJPEG/rtpplay and indexed MP4
  with an H.264 `avc1` (`mp4avc`) or H.265 `hvc1`/`hev1` (`mp4hevc`) track: one segment per
  sample with exact source spans, every other byte typed container structure, `avcC`/`hvcC`
  parameter sets read back from custody; indexed, fragmented (`moof`/`trun`) and QuickTime
  (`.mov`) files; Matroska/WebM with one H.264 or H.265 track (`mkvavc`/`mkvhevc`, CRC-32
  verified, known or unknown-size Segments and Clusters, frames byte-identical to the MP4
  samples); decode
  bit-exact against FFmpeg on moov-first, interleaved-audio moov-last and fragmented fixtures,
  including CRA-led H.265 ranges, and FSS's own fragment muxer output reads back exactly
  (`ingest::file_adapter`, `fss-file import`); RTSP negotiation, Digest authentication and interleaved-TCP capture
  (`rtsp::*`, `std::net::TcpStream`); native HTTP MJPEG capture (`ingest::http_camera`); local
  capture archives with checkpoints, recovery, pins and verify/export (`fss-archive`).
- **Durable HTTP reconnect capture:** `fss-capture-reconnect --durable-history yes` now
  drives the existing durable history owner. Each ended generation emits its exact prepared
  history pin before publication, then retains the source-closed boundary root before allowing
  another connection. Reconnect release rechecks original custody after output delays. A
  separate whole-run history allowance is bound into the opt-in approval; incomplete current
  prefixes stay separate from completed history. The selected history can be verified after
  restart; acquisition still uses an explicit finite generation plan. See
  [durable reconnect history](docs/HTTP_RECONNECT_HISTORY.md).
- **Media:** RTP H.264/H.265 depacketization (`fss-packet`); baseline JPEG/MJPEG decode, gray and
  YCbCr 4:4:4/4:2:2/4:2:0 (`fss-codec-mjpeg`, `fss-file decode`); fragmented-MP4 remux for AVC/HEVC
  (`fss-container`); H.264 pixel decode for Baseline, Main and High profile (CABAC and CAVLC,
  I/P/B slices in display order, 8x8 transform, scaling matrices, weighted prediction), bit-exact
  against FFmpeg on 31 fixtures (`fss-codec-h264`), wired into retained decode (`fss-file decode`
  on Annex-B imports, ranges starting at an IDR). H.265/HEVC Main-profile pixel decode
  (intra, P/B inter, deblocking, SAO, WPP, slices, scaling lists) is bit-exact against FFmpeg on 39
  fixtures (`fss-codec-h265`), wired into ingest: `fss-file import` retains HEVC Annex-B as
  `hevc` (explicit `--media-format hevc`; auto-detection only for an unambiguous first NAL header,
  otherwise a typed refusal) with H.265 access-unit splitting, and `fss-file decode`,
  `fss-event watch` and `fss-event corroborate` decode IRAP-led ranges (a CRA-led range skips its
  RASL pictures and lists them). HEVC long-term reference pictures (the "smart codec"
  pattern) decode bit-exactly against FFmpeg on two rewritten-reference fixtures. Not
  implemented: HEVC Main 10/RExt, tiles, dependent slices; interlaced and 4:2:2/4:4:4/10-bit
  H.264.
- **Motion over retained video (fss-21vpr):** `fss-file motion` now accepts H.264/H.265
  Annex B and supported MP4, QuickTime, fragmented MP4 and Matroska imports. Native range
  decoders feed luma comparisons in display order while preserving original source segments,
  capsules and canonical frame receipts. Video reports use v2 and explicitly identify frames
  as unpublished; JPEG reports keep v1. Decode admission and pixel comparisons have cumulative
  limits, partial reports preserve successful observations and explicit RASL exclusions, and
  recovery replays the original IDR/IRAP range. Pixel change remains unclassified activity,
  never a person, intrusion or absence claim. See [the workflow](docs/MEDIA_ANALYSIS_WORKFLOW.md).
- **Pipeline and evaluation:** `fss-event watch` runs decode -> foreground -> Kalman -> zone
  eventgen over a retained import and publishes approval-gated, unclassified, single-sensor
  candidates. `fss-event corroborate` associates two sensors' ground-zone entries (owner
  homographies, not calibration; operator capture hints; worst-case interval time gate) into
  approval-gated corroborated events, and `fss-event alert` prepares, then commits and sends one
  plaintext webhook per corroborated event under separate exact approvals (2xx = relay acceptance
  only; lost ack = indeterminate; no resend). Proven on synthetic scenes and a loopback relay
  only, not on real cameras or detection quality. `evaluation` scores candidates against labels (AUPRC, recall at a false-alert
  budget, time to detect, not_observable). No real labelled corpus exists yet.
- **Common-cause-aware event corroboration:** `fss-event corroborate --failure-domain
  KIND:ID=CAMERA[,CAMERA...]` binds declared network, power, clock, host, model, calibration
  and replay dependencies to retained sensor identities. Overlapping causes form transitive
  supporting components. Matching entries in one component remain `Witnessed`/`hold` and
  cannot prepare an alert; their observations are retained. Canonical declarations and the
  rederivable source-bound assessment are retained with each approved event and bind its exact
  proposal. The report exposes the complete decomposition and states that undeclared causes
  and physical independence remain unknown. With no declarations the existing sensor-only
  reference rule remains, explicitly labelled as an assumption. Health-screened proposals also
  fingerprint all final evidence edges, so preview and stored alert eligibility agree; corrected
  health candidates use new identities. See [the workflow](docs/INTERVAL_CORROBORATION.md).
- **Verified package-event recovery (fss-xsz23):** `fss-event read --event-id event:package:...`
  reopens a published package candidate and can export its canonical event and analysis without
  the original source, model package or loose report files. The reader verifies the actual
  revision chain, retained proof graph, detections and source custody; exact retries preserve
  the original root, revision and anchor. Damaged/deleted evidence, changed successors and stale
  computation/privacy bindings are refused without repair. Seven reference recovery tests and
  two CLI recovery/continuity tests pass natively. Existing valid durable encodings remain
  unchanged. See [package-event continuity](docs/PACKAGE_EVENT_CONTINUITY.md).
- **Coverage witnesses (fss-fnrgr):** ordinary `fss-event watch` / `fss-event corroborate` reports
  proposes a coverage record: one fss-core `CoverageWitness` per (sensor, zone, maximal contiguous
  interval) decoded without gap or skipped segment, past background warm-up (4 frames) and
  confirmation latency, image zone inside the frame, capture time an operator hint and no source
  gap earlier in the import, bound to the exact pipeline generation; every other frame is a
  typed uncovered interval (zone entries name their event). Only `--retain-coverage <approval>`
  retains it (`coverage_witness` ledger family); unknown capture time never yields a witness.
  Proven on synthetic MJPEG scenes only; the witness certifies what the uncalibrated pipeline
  would have emitted, not detection quality.
- **HTTP archive to retained recording:** `fss-import-http` replays an exact captured HTTP/MJPEG
  prefix through the native parser and imports every complete JPEG under an explicit camera and
  timing declaration. The reconstructed MJPEG, original HTTP bytes, root metadata, frame maps and
  source capsules share one retained publication closure. Native decode, inference and watch can
  then use the returned identity after the independent archive is removed. Current target-sensor
  masks still apply; unknown capture times and incomplete source endings stay explicit. The
  no-I/O plan binds source, destination, principal and bounds; committed retries verify original
  custody before continuing. This implementation profile adds no live-device certification.
  See [the import workflow](docs/http_archive_import.md).
- **Restartable HTTP history analysis:** `fss-watch-http-history` verifies an independently saved
  durable reconnect history and explicitly binds every selected generation to a sensor, stream,
  receive time and capture-time assumption. One original-retention approval reconciles all
  source-closed recording imports, then runs native whole-recording entry analysis with fresh
  tracking per reconnect. Exact retries reuse verified completed imports and recompute reports;
  empty responses and prefixes without a complete JPEG remain explicit. All per-generation
  processing reservations are summed before I/O, source/framing budgets remain shared, and the
  selected original history is reverified before output. Current masks and optional health
  screening apply. Eligible proposals include separate exact event-publication commands that
  need only retained destination custody. This finite synchronous workflow creates no daemon,
  reconnect authority, automatic event or absence claim. See [the workflow](docs/HTTP_HISTORY_WATCH.md).
- **Exact RTSP campaign analysis (2026-10-22, reference):** `fss-watch-rtsp-campaign` verifies
  an independently saved history prefix and binds every selected start to its complete native
  catalogs or an explicit no-catalog state. Source-closed imports span independent archives;
  native watch runs at one final destination anchor with separate tracking per attempt. Failed,
  empty, unavailable, start-only and unindexed-picture observations stay explicit. Shared work
  and lifetime source-IO ceilings apply; exact retries reuse imports, and native watch reruns
  work with source archives offline. The focused native run passed 12 core, 4 scoped-publication,
  10 new CLI, 7 existing selected-watch and 4 real-process tests. This grants no automatic event,
  capture resume, cross-attempt continuity, absence or field qualification. See the
  [workflow and focused proof](docs/rtsp_campaign_watch.md).
- **Whole-recording zone observations:** `fss-event watch --stream-watch` follows one native
  foreground model and tracker across up to 65,536 retained MJPEG, AVC or HEVC segments, including
  the former 128-frame boundary. Each tracker epoch can produce one unclassified entry candidate
  per track and zone, only from a confirmed actual match strictly inside the zone. Source gaps
  and tolerated decoder refusals restart tracking. Source reads (including inter-coded recovery
  probes), pixels, assignment work and trace bytes have aggregate limits; none reset at chunk or
  decoder boundaries. Approvals bind the complete scan, limits and exact privacy generation.
  Optional conservative health screening blocks publication for the whole scan on findings or
  incomplete screening. This mode grants neither absence certification nor alerts. Native
  synthetic integration cases cover late entries, gaps, codecs, resource refusals, privacy,
  retained custody and recovery; qualification status must come from an executed run.
  See [the workflow](docs/long_recording_watch.md).
- **Whole-recording two-camera corroboration:** `fss-event corroborate --stream-corroborate`
  scans up to 65,536 native MJPEG, AVC or HEVC segments per camera with persistent tracking.
  Confirmed actual samples can enter an owner ground zone after the former 128-frame boundary;
  recovery epochs cannot be bridged. Complete retained camera analyses and owner transforms,
  zones and thresholds support exact proposals under worst-case interval/distance gates and
  existing common-cause contraction. Current masks apply before perception; degraded whole-scan
  health blocks publication. Separate scan budgets, explicit exclusions, exact source/privacy
  revalidation and cold retries preserve the existing authority boundaries. Trained packages
  annotate both recordings under global inference/head work limits and retain full cold replay
  custody. Pose and coverage-retention modes remain outside this streaming composition.
  See [the workflow](docs/long_recording_corroboration.md).
- **Cached analysis publication:** short watch, two-camera corroboration and streaming
  modes revalidate their original deployment, principal, current privacy generation, source
  deletion state, retained source bytes and analyzed capsule payloads before publication,
  including exact retries. Short watch and corroboration apply the same check before coverage
  retention. A changed mask, deleted source or damaged quiet-frame capsule cannot be revived by
  an old in-memory report. Historical short-watch, corroboration and dwell encodings stay stable.
- **Whole-recording dwell for inter-coded video:** `fss-event watch --stream-dwell` (long dwell,
  up to 65,536 frames in one pass) now accepts H.264 and H.265 imports (Annex-B, MP4,
  QuickTime, Matroska) as well as MJPEG: frames come from streaming IDR/IRAP-led range decoders in display
  order, dwell positions are display positions bound to coding segments in the trace, opt-in
  tolerance restarts at the next IDR/IRAP, and inter-coded scans bind their own analysis
  policy. Proven on a synthetic 300-frame B-picture MP4 (library and CLI, preview through
  publication); an Annex-B B-picture stream timed by coding order is refused, not reordered.
- **Opt-in recorded visual screening:** `fss-event watch --sensor-health conservative-v1`
  and `fss-event corroborate --sensor-health conservative-v1` screen already decoded,
  privacy-masked pixels for exact frame repetition, sustained dark/bright clipping and contrast
  collapse. Suspect runs cannot support candidates or coverage witnesses; the report and
  retained coverage carry source-bound measurements, complete qualifying-run
  `sensor_health_degraded` intervals and `sensor_health_dependent_track` exclusions for withdrawn
  track histories, preventing an earlier positive entry from becoming false absence.
  Each corroboration camera is screened separately. Clear results explicitly say
  `clear_screen_not_health_evidence`; policy and measurements bind approvals, including
  post-publication coverage reanalysis. Existing unscreened bytes remain unchanged. The
  128-frame recorded bound remains; streaming dwell keeps its separate whole-scan gate, and
  short non-stream dwell with screening is refused. All eight native recorded-health CLI
  regressions pass, targeting the admission and authority boundary. No physical-health or
  tamper-detection claim.
  See [the screening workflow](docs/long_recording_health.md).
- **Geometric ground-zone coverage (fss-2h5zq.53):** corroborate ground zones are sampled on the
  ground plane (8x8 grid by default), projected through the owner homography or an owner
  calibrated pose (checked against the homography), and, with an owner fss-twin scene mesh and a
  pose, ray-tested for occlusion; the record keeps the visible fraction, sampling and occlusion
  model, and a zone below the registered threshold is `occluded`/`outside_frustum` with no
  witness. Without a mesh the claim is explicitly frustum-only (`occlusion_unknown`) in the
  witness predicate and in orient. Grid, threshold, pose and mesh digest are bound into the
  pipeline generation. Proven on synthetic scenes and a synthetic two-object mesh through the
  binaries; no real camera calibration, lens model or real owner mesh has been exercised, and
  `watch` has no ground zones (its image-zone coverage is byte-identical, pinned).
- **Site calibration (fss-x8j0v, open):** a first-party bundle adjuster (fss-geometry: Schur-
  complement Levenberg-Marquardt, typed intrinsics refinement, explicit or control-point gauge,
  covariance, generation invalidators) and joint multi-camera refinement against an owner atlas
  (fss-twin). `fss-event calibrate` builds a digest-bound calibration (`FSSCAL01/02`) from owner
  correspondence files or still JPEG frames (native FAST-9/BRIEF features, cross-camera ties);
  `fss-event calibration adopt|invalidate|show` retains approval-gated adoptions and immutable
  owner withdrawals of exact current adoptions. Withdrawn bases cannot authorize new coverage
  or current orientation/graph/timeline/follow witnesses; historical-prefix queries preserve
  their earlier state. Recovery requires a different calibration digest, a strictly newer camera
  generation with neither lower, and fresh approval bound to the withdrawal. Adoption and
  withdrawal authority survive source deletion. `corroborate --calibration`
  uses the calibrated poses, refuses stale or unadopted calibrations, binds pose provenance into
  coverage records, and withholds absence witnesses for zones whose visibility changes under the
  calibration covariance. Proven on synthetic scenes only; per-camera time offset and real-footage
  accuracy are open, and adoption/withdrawal are owner authority, not observations of the camera.
  The invalidation codec has four passing native exact-source tests; the added reference and CLI
  contracts remain unexecuted in the resource-constrained build environment. The bounded
  `calibration monitor|monitor-replay` path now measures frozen-pose residuals from independent
  retained native exposures and retains approved replayable observations. Continuous physical
  monitoring and deployment accuracy remain open (FSS-091); see the scoped implementation below.
- **Decode refusals as coverage gaps (fss-fnrgr follow-up):** `watch --tolerate-decode-refusals`
  (opt-in) records a mid-recording refusal or source gap as `decode_refused` intervals with the
  error id, resumes H.264/H.265 at the next IDR/IRAP, restarts tracking (no bridging) and never
  lets a witness or a follow silence certificate span the gap. Default behaviour is unchanged.
  Not wired into `corroborate`; the detector cascade is refused over a gapped range.
- **Privacy masks (fss-bgqkd):** `fss-event privacy-mask declare` retains an owner-declared,
  per-sensor rectangle mask (declared stream resolution, 1..32 `transform:bounding_box_redact`
  regions) only with its exact approval (`privacy_mask_policy` ledger family, one generation per
  approval, stale approvals refused). Every retained decode (JPEG/MJPEG luma and RGB, H.264, H.265,
  video RGB) fills masked pixels before any consumer; receipts bind the policy or an explicit
  no-policy marker; lineages of different mask generations never share identities; zones with
  any masked pixel are `privacy_masked` / `not_observable`; raw export and superseded-lineage
  reads are refused. Retained file imports only: live capture paths, deletion closure, retention
  and biometric controls remain open (PRIVACY.md 4.1). Composes with geometric ground zones (a
  sample on a masked pixel is `privacy_masked`, counted once; version-3 coverage records) and
  with tolerant decode (decoded frames masked; `decode_refused` precedes `privacy_masked`).
- **Certified graph family (fss-w96u7, FSS-165):** `ALG-BRIDGE-001`
  (articulation points and bridges) in the new `fss-graph-algorithms` crate: an iterative Tarjan
  DFS over a canonical immutable undirected simple graph (stable identities, registered tie-break
  `tie:stable-node-identity-then-stable-edge-identity:v1`), plus the nodes each cut vertex or
  bridge separates from a declared root. Every run emits the fss-core `GraphAlgorithmWitness`
  (`fss.graph_algorithm_witness.v1`, now an implemented schema) and checks its counters against
  the registered bound (`n` visits, `2m` scans, `2m + n` low-link updates) in the runtime path; a
  violation or exhausted budget fails closed with no answer. Certified against a brute-force
  removal oracle on 4,000 seeded graphs (random, trees, paths, cycles, stars, cliques, barbells,
  lollipops, grids, disjoint unions, coverage shapes) plus insertion-order, orientation and
  relabelling metamorphic tests. `fss-event graph single-points --root DIR --site SITE` projects
  retained coverage records into a `SensorCoverageGraph` (plane, sensors, zone scopes; a
  sensor-zone edge per retained witness) and reports, read-only, each zone's observers and the
  sensors whose single loss leaves it without any retained witness. Proven on synthetic
  deployments built through `fss-file import` and `fss-event watch`. Not qualified: no
  FrankenNetworkX differential (gate `INT-FNX-001`), snapshot-invalidation, capability
  noninterference or incremental/full lanes; witness intervals are not intersected and no failure
  domain beyond the sensor itself (network, power, clock, host) is modelled; the other 26
  registered algorithms remain `specified`.
  reads are refused. Composes with geometric ground zones (a sample on a masked pixel is
  `privacy_masked`, counted once; version-3 coverage records) and with tolerant decode (decoded
  frames masked; `decode_refused` precedes `privacy_masked`). Live, recording and replay paths
  (fss-g9gml): live HTTP HOG and RGB acquisition, archived HTTP RGB replay, HTTP recording decode,
  `fss-archive check-http` (`--privacy-root/--site/--sensor`), RGB evidence replay and retained
  MJPEG health screening apply the named sensor's current policy per decoded frame; owner grids or
  backgrounds admitting masked pixels and decodes naming no sensor are refused; no-policy bytes
  are golden-pinned; RTSP live capture decodes no pixels. Raw custody export is refused for a
  masked sensor (`fss-file extract`, `fss-archive export --privacy-root --site`; fss-nswce);
  archived HTTP wire reads have no export command. Biometric controls remain open (PRIVACY.md 4.1).
- **Deletion closure (fss-x4a.9.7, FSS-037; scopes fss-x4a.30.86.20/21):** `fss-event delete plan
  --import-id | --sensor-id | --event-id` computes the graph-complete closure of one retained
  import, or of the union of retained imports of one sensor or reachable from one event (scoped
  plans are `fss.deletion_plan.v2`, binding the scope; objects shared outside the scope are kept
  and listed) (every ledger batch and visible root that holds,
  names or embeds a digest of its derivatives: custody, decoded frames and receipts, coverage and
  package-detection records, event provenance, attributable staging leftovers) as a sealed,
  digest-bound plan; `delete commit --plan --approve` revalidates it against the current head,
  appends the deletion record first (`deletion_record`, one `deletion_tombstone` successor per
  exclusively deleted ledger object, one `local_root_retraction` per root), unlinks root records
  and spool objects, verifies absence and appends the completion record; it resumes exactly once
  after an interruption at any cut point. Events keep their revision history (no new revision);
  their evidence and the import read as `deleted` (`ERR-EVIDENCE-DELETED-001`), and orient/explain
  say so. An open or indeterminate alert on the evidence blocks the commit. Local unlinking only:
  not cryptographic erasure (the spool is not encrypted); filesystem recovery, backups, the input
  file and operator exports are named out of scope or unknown copies. Owner evidence holds and
  minimum-retention deadlines (`fss-hold place|release|retain|due|expire`) block deletion of a held
  import and its derivatives, including every member of a scoped plan. No automatic retention
  policy, no remote archive or replica deletion, no person/data-subject scope (none exists), and
  `PUB-DELETE-001` stays `specified` (PRIVACY.md 8.1).
- **Models:** scalar executor over the FSS IR (Conv2d, MatMul, pooling, norms, activations) with
  Safetensors weights (`scalar_executor`, `fss-infer`). One trained detector package ships:
  YOLOX-Nano COCO-80 (`models/yolox-nano/`, `MOD-YOLOXNANO-001`, Apache-2.0), imported offline
  from the pinned upstream ONNX by a first-party importer, loaded only through the digest-verified
  package path (`ingest::rgb_package`), and run over retained MJPEG/H.264/H.265 imports by
  `fss-infer package-detect` (H.264/H.265 in real colour: decoded luma and chroma through a
  declared BT.601 limited-range transform whose Y/Cb/Cr planes reassemble FFmpeg's `yuv420p`
  oracle frames). The scalar executor matches the onnxruntime lab oracle within 3e-5 (tolerance
  1e-3) with identical detections on three pinned inputs; it takes ~3 s per 416x416 frame in
  release. **Detection cascade (fss-704tz):** `fss-event watch`/`corroborate`
  `--detector-package ... --detector-max-inferences N` run the package only on frames the
  foreground/Kalman/zone gate selected (entry, confirmation, following frames; explicit budget,
  typed budget exhaustion), associate detections to tracks by IoU and attach uncalibrated class
  evidence (label, score, package digest/generation, frame and capsule digests); candidates stay
  `Unclassified` and single-sensor, the corroboration policy event is unchanged, and coverage
  binds the detector generation. `fss-infer package-detect --retain yes` -> `fss-event report
  --package-report` -> `prepare`/`publish` records unclassified, indeterminate package-track
  events. Proven on a synthetic silhouette scene (one inference per test), not on real footage;
  no quality, recall or calibration is claimed on any deployment data. The other trained weights
  are the OpenCV HOG people SVM (`fss-twin`), with no claimed recall.
  `fss-infer package-detect` (H.264/H.265 as grayscale: retained decode is luma-only). The scalar
  executor matches the onnxruntime lab oracle within 3e-5 (tolerance 1e-3) with identical detections
  on three pinned inputs. `RgbDetectorPackage::load` now defaults to the optimized CPU executor
  (`optimized_executor`, fss-bd99t), certified bit-identical to the scalar reference by in-tree
  differential tests and the conformance test; measured median 193 ms vs 3085 ms scalar per
  416x416 frame on one shared worker (docs/PERF_LEDGER.md PERF-001). The scalar reference stays
  selectable (`load_with_backend`, `fss-infer package-detect --kernels scalar-reference`), and the
  selected kernel generation is bound into the model digest. Optional deterministic
  multi-threaded Conv2d (fss-zczw0): `ExecThreads` / `--threads N|auto` (default 1) splits
  convolution outputs into contiguous per-thread chunks on `std::thread::scope` workers. It is
  certified bit-identical for 1, 2, 3, 4, 7 and 8 threads (random geometries and the YOLOX
  conformance inputs), and the count reaches no identity. On the shared, oversubscribed hosts
  measured it gave no wall-time gain (PERF-002, e.g. 233.8 vs 231.0 ms median at 1 vs 8 threads
  under load 70-84 on 16 CPUs), so no speedup is claimed. x86-64 SSE2 baseline only; not measured
  on arm64. No quality, recall or
  calibration is claimed on any deployment data, and `fss-event report` cannot yet consume these
  detections. The other trained weights are the OpenCV HOG people SVM (`fss-twin`), with no claimed
  recall.
- **Perception:** running-variance foreground detection, HOG multiscale scan, Kalman
  constant-velocity tracking with Hungarian assignment, global cross-camera assignment over
  caller-supplied ground-plane points, zone-gated event candidates (`ingest::{foreground, tracker,
  cross_camera, eventgen}`). Event quality (AUPRC, recall at a false-alert budget) is not measured.
- **Effects:** a native plaintext HTTP webhook transport behind durable authorization gates
  (`alert::webhook`), driven by `fss-event alert` for events corroborated by two independent
  sensors (`fss-event corroborate`). Only plaintext relays, no TLS, no retries; a 2xx proves relay
  acceptance only. Sensor independence rests on operator-declared sensor identities.
- **Operations:** `fss doctor --json --root <dir>` inspects a deployment read-only; `fss-lab` runs
  its six scenarios on `ReferenceDeployment` (mock model and simulated alert provider).
- **Agent reads (fss/1, reference CLI and local read-only MCP):** `fss session orient` (AOP-003, alias `fss orient`),
  `fss explain` (AOP-011), and `fss session follow` (AOP-004, alias `fss follow`) answer read-only in the registered `AgentResponseEnvelope`. Every
  orientation emits a content-bound anchor token (site, commit, effect-journal records, and a
  binding over the anchor, ledger root, and effect-journal root); `fss follow --since <token>`
  compiles the situation as of that anchor from the committed ledger and effect-journal prefix
  alone and returns the reference `MeaningfulDelta` engine's delta to the head, paged through an
  exact `follow_stream` continuation (every page carries the full class set; protected items
  first; unknown, foreign, and ahead anchors and altered or wrong-stream continuations are typed
  refusals). Orientations now carry one local-state effect cell per durable operation, so a
  prepared alert surfaces as protected obligation and effect-uncertainty classes. Orient assesses
  every objective zone as `covered`, `not_observable` or `stale` from retained coverage records
  and is `complete` only when every zone is covered over its declared window; then a follow whose
  basis and head are the same committed position returns the engine's silence certificate bound
  to the witnesses. The registered semantic comparison also permits certified silence across
  harmless successor commits; without coverage the persisting gap stays protected
  `coverage_loss`. Optional `--wait-ms 1..10000` (native MCP `wait_ms`) parks only on a
  validated certified-quiet exact head, within 41 attempted native reads. Initial protected or
  material context returns immediately. A harmless initial anchor mismatch or any complete
  authority/effect anchor advance after a park returns `ERR-AGENT-RESNAPSHOT-001`, both exact
  anchor proofs, and a null payload; intervening protected transitions are not silently
  coalesced. Deadline/cancellation/source failures also return no interval silence claim, with
  checked cumulative known costs and explicit unmetered-work disclosure. Caller-owned control
  checkpoints guard reads, hydration, time and sleep; evidence time and cursor/session leases
  never renew. No durable subscription, universal request-envelope ingress, in-flight MCP
  cancellation or follow-latency SLO is claimed. See [bounded follow waiting](docs/AGENT_FOLLOW_WAIT.md).
- **Agent sessions (fss/1, CLI only):** `fss session open` (AOP-001) opens a durable
  mission-scoped session and its revision-zero workspace at the current orient anchor through the
  existing `DurableSessionStore` (a session journal under `<root>/agent/sessions/` with an
  atomically replaced pinned root; a rollback or foreign journal is refused, never repaired) and
  publishes the mission statement root-last under `<root>/agent/publications/`; an identical open
  is an exact retry. `fss handoff` (AOP-012, alias `fss session handoff`) seals the situation as of the session's
  anchor with the existing handoff sealing code and publishes a root-last handoff record (plus the
  session and workspace revision as `agent_session.v1`/`agent_session_capsule.v1`); a crash at
  any publication cut point leaves the handoff absent or complete. `fss session resume` (AOP-002)
  refuses unknown, tampered, expired, unauthorized, and foreign handoffs, compares the situation
  as of the handoff anchor with the head through the reference `MeaningfulDelta` engine, lists
  every invalidated assumption, action, and anchor-bound fact, and rebases the session and
  workspace onto the head in one atomic journal command. Only agent-plane state is written; the
  authority ledger, effect journal, and deployment spool stay byte-identical. Leases and handoff
  lifetimes run on the deployment evidence clock; there is no authentication (principals are
  audit labels) and no MCP transport. Open drifts: `architecture/agent_contracts.json`.
- **Agent operation grammar completed on the CLI (fss/1, 2026-10-06):** all 14 registered
  operations now have an `fss` surface. `fss investigate` (AOP-006) projects the existing durable
  case engine onto deployment roots: open (draft at the session's exact anchor and contract
  basis, deadline on the evidence clock), inspect, list, activate, cite, assess, set-state,
  conclude, rebase, readmit, expand; dispositions stay orthogonal to knowledge states, every
  change is an optimistic CAS on the exact revision digest, refusals are typed, and the
  session-bound situation lists one `affordance:investigate:<case>` per open case (inside the
  capsule identity) and fills `activeInvestigations` in situation and handoff payloads. After a
  `session resume`, open cases are listed as invalidated and refused as stale until rebased; old
  citations then need readmission. `fss plan --intent alert` (AOP-007) publishes a witnessed
  `fss.agent_control_plan.v1` DAG (observe, decide, prepare, commit, record, reconcile) bound to
  the session situation's frame and WorldEnvelope digests, naming the activity worlds the commit
  serves and the artifact worlds where it is a false alarm; with the operator's exact plan
  approval it durably prepares. `fss commit` (AOP-008) revalidates the plan and both approvals,
  commits before any I/O and sends exactly one webhook (2xx = relay acceptance only; a lost
  acknowledgement is indeterminate and never resent). `fss wait` (AOP-009) is a bounded
  read-only poll; `fss cancel` (AOP-010) previews and then cancels a still-prepared operation
  under exact approval. A published plan is mission state, not conversation: until its
  operation is terminal in the head's effect journal it appears in the session-bound situation as
  a blocked `affordance:plan:<plan>` (inside the capsule identity) and in `activePlans` of
  situation and handoff payloads. `fss plan --close` (the AOP-007 close intent family,
  AGT-LAYER-009, FSS-230) closes a terminal plan by publishing its immutable execution episode
  root-last: predictions with their observed states (delivery, event revision, and a never
  observed "warranted" prediction), step and effect receipts, the obligation, outcome
  predicates, measured resource use only, attribution hypotheses (rule-derived plus the
  principal's feedback about the plan, operation, or event, under an explicitly uniform prior),
  and residual uncertainty; one episode per plan, never rewritten. A compiled plan that was
  never prepared closes as *withdrawn* (an episode with no effect receipts) under the deployment
  lock, and its exact approval then never prepares it. A terminal plan stays in
  `activePlans` (as a probe affordance) until closed. Because the frozen public registry lets
  AOP-007 answer only the control plan, the episode rendering is hydrated through proof pointers
  (open drift in `architecture/agent_contracts.json`). Work claims (FSS-226) are the
  work-claiming intent family of `fss investigate` (`--transition claim|claim-inspect|claim-list|
  claim-activate|claim-progress|claim-block|claim-complete|claim-release|claim-renew|
  claim-expire|claim-transfer|claim-reclaim`): a claim reserves one exact unit of case work (the
  case, or one hypothesis, discriminator, or probe of it) for one session through the journaled
  coordination engine, so the same work claimed by another session is a typed
  `ERR-AGENT-WORK-CLAIM-CONFLICT-001`; only the holder changes it (CAS on the exact revision),
  dependents activate only after their dependencies complete, transfers need explicit
  activation, and leases (on the evidence clock, at most 300 s) appear as claim affordances and
  in the handoff's `leases`. Claims coordinate cognition only and confer no effect authority.
  Claim answers and the case `list` are the registered `fss.agent_cognitive_envelope.v1`
  (AOP-006 allowlists only it and the investigation state); a handoff's identity binds the
  situation fingerprint, so a re-handoff after agent-plane changes at the same anchor is a new
  handoff. Shared findings (FSS-227) are the case-board intent family of `fss investigate`
  (`--transition finding|finding-withdraw|finding-list`): an immutable, root-last,
  evidence-linked claim about a case (optionally a hypothesis) with its own knowledge state,
  published with a hydratable `fss.agent_finding.v1` rendering; a later finding may supersede
  (one successor each, only while active), withdraw, or explicitly disagree with findings of the
  same case. Two active findings in disagreement are both reported `conflicted` (their recorded
  states kept), the situation lists one probe per disputed finding, and the conflict stays until a
  supersession or withdrawal ends it; superseded and withdrawn findings stay readable as `stale`.
  Handoffs carry the active findings (no longer a hard-coded empty list). A handoff's
  obligations, prepared operations, and indeterminate effects are read from
  the head's effect journal (live state), not from the session's older anchor. The first
  end-to-end agent rehearsal (FSS-240, `agent_rehearsal_contract`) drives one mission through
  the real binaries: orient, explain, session open, case open/activate, probe claim, cite and
  assess, plan on the case, approve, handoff, resume (which names the new obligation), commit
  (one dispatch), wait, owner-attested reconcile, close (episode), advisory feedback citing the
  episode, case conclusion, and a final handoff with nothing active, validating every answer
  against its schema and retaining a JSON-lines transcript (`FSS_REHEARSAL_TRANSCRIPT`).
  `fss feedback` (AOP-013) publishes grounded, evidence-linked advisory
  proposals (`activePolicyMutation: false`). `fss-event alert` and the agent grammar share one
  alert core (`fss_cli::alert_effect`), so an operation prepared by either is the same operation.
  The synchronous stdio MCP adapter (`fss-mcp`) exposes the full 14-operation `fss/1` surface
  (`session_open`, `session_resume`, `handoff`, `session_orient`, `explain`, `session_follow`,
  `query`, `investigate` with work claims and findings, `plan` with `--close`, `commit` with
  `--reconcile`, `wait`, `cancel`, `feedback`, and `doctor`). `fss commit --reconcile
  delivered|not_delivered` (the AOP-008 reconcile intent) discharges a dispatched alert's
  obligation on the owner's attestation (evidence digest and statement, bound to the exact
  receipt): the attestation is published root-last to the ledger first, then the journal moves
  `indeterminate`/`adapter_accepted` to `observed` and `verified`, or to `failed`; preview, then
  exact approval; never a resend; explicitly `operator_asserted`, not a provider receipt. Limits:
  alert is the only plan intent; no provider lookup exists for webhook relays; probes are
  recorded, never executed; no learning proposals or
  promotion, ExperienceCapsule, or multi-agent schedule qualification yet; proven on synthetic fixtures and a
  loopback relay only (`investigate_cli_contract`, `agent_effect_cli_contract`,
  `work_claim_cli_contract`, `finding_cli_contract`, `agent_rehearsal_contract`).

Architectural deviations to resolve: device and alert I/O use blocking `std::net` rather than
Asupersync (owner decision `fss-x4a.8.1` is open), and the workspace has zero third-party crates.

## Implemented deterministic reference spine

### Canonical authority, evidence, and custody

- Stable typed identities and canonical encoding.
- Content digests and root-closed object manifests.
- Immutable sensor capsules and capture-time uncertainty intervals.
- Coverage witnesses and explicit negative-evidence boundaries.
- Ordered `EvidenceDeltaBatch` authority history and exact `LedgerAnchor` succession.
- Durable reference journal recovery with incomplete-tail policy.
- Child-first, root-last publication into the reference ledger.
- Deterministic virtual acquisition, transport mutation, replay bundles, and mock-model execution.

### Events, policy, and effects

- Evidence-linked event hypotheses with explicit lifecycle state.
- Reference unknown-presence policy that requires independent failure domains before alert preparation.
- Separate alert prepare, commit, provider observation, reconciliation, and terminal publication stages.
- Idempotency identities, operation receipts, obligations, and indeterminate-effect retention.
- Guarded situation projection: only an exact local `Prepared` receipt preserves commit; missing or later operation state exposes status/reconciliation.
- Rejection of forged, structurally inconsistent, stale, or mismatched effect receipts.

### Agent situation and control membrane

- `ContractBasis`, `KnowledgeCell`, `PossibleWorld`, `WorldEnvelope`, `ActionAffordance`, `SituationFrame`, `SituationCapsule`, and root-closed handoff contracts.
- Conservative distinction among known, estimated, unknown, conflicted, stale, not observable, redacted, indeterminate, and not applicable state.
- Retention of protected high-consequence worlds rather than rank-only pruning.
- Categorized control envelope for robust, conditional, information-gathering, wait, blocked, and unavailable affordances.
- Full multidimensional resource state and action cost, including latency, tokens, bytes, model calls, CPU, accelerator, energy, network, storage operations, privacy exposure, and operator attention.
- Proof-bearing semantic context packs and compression receipts with critical-preservation checks and priced expansion handles.
- Work on `FSS-217` (in progress, 2026-12-18) keeps coverage handles and distinct unobservable claims in the mandatory context. The reference selector scores the remaining disclosed items by new item, class and basis identities per unrounded token byte, breaking exact ties by priority then item ID. It respects the reserved token and byte budgets, continuation size and pack cardinality. This is a deterministic coverage heuristic. It does not estimate decision loss or assert independence of the evidence.
- The summary carries the first current statement once. When coverage handles exist, they occupy the summary basis and overflow into additional mandatory items. The pack's situation fingerprint binds the exact frame and world envelope, including both IDs. The v2 frontier changes derived pack and continuation identities. Request a new projection against the authorized frame before resuming a v1 selection.
- Verification replays selection and checks the pack and receipt, including the producer's declared source omissions. Proving what the producer left out still requires the upstream evidence. Cross-surface qualification and GATE-115 remain open.
- Deterministic reference situation publications binding situation, control, resources, context, compression, and proof roots.

### Meaningful change and continuation

- Deterministic `MeaningfulDelta` comparison between exact situation publications.
- Protected non-coalescible classes for contradictions, coverage loss and recovery, plan invalidation, obligation change, external-effect uncertainty, authority/policy change, and terminal transitions. Recovery alone retains high priority. A simultaneous loss takes precedence. Urgent updates also survive backpressure regardless of class.
- Validation for `FSS-208` checks protected statement lists in both directions, current contradiction evidence and authority epoch changes. Merging requires the exact intermediate frame as well as the anchor, session and contract basis. Reclassify from both publications if a stored delta fails these checks. A standalone delta cannot establish transitions that require an absent prior cell.
- Explicit tracking of known-premise removal and contradiction resolution.
- The `FSS-219` check compares the ordered next-step list and checks whether each retained recommendation still names the same operation, target, class, world scope, capabilities, reversibility and branch condition. A changed execution assumption produces a protected invalidation naming the fields involved. A rationale edit changes the frontier without invalidating the action by itself. Repricing alone preserves the recommendation, with resource pressure reported separately.
- Separation of resource pressure from material world change.
- Silence certificates proving no decision-relevant change, including across harmless successor commits.
- Exact continuation streams with content-bound entries, page digests, monotone positions, expiry, stream identity, contract basis, anchor, view, and session checks.
- Exposed read-only through `fss session follow` (AOP-004) over real deployments, comparing an as-of-anchor orientation (committed prefix only) with the head's under the registered `meaningfulDeltaComparison` rules, so a harmless successor commit over complete coverage yields a certified silence (`coverage_cli_contract.rs`).
- Used by `fss session resume` (AOP-002) to list what changed and what was invalidated between a handoff anchor and the head.
- Lineage-bound terminal classification is pinned to the stores compiled against (fss-1s6ac): a byte copy of the authority ledger or effect journal can neither record nor vouch for the original's lineage or discharge its obligations (typed fork refusals), and the publication lineage is a sealed namespace written only by `record_reference_publication` (`ERR-LEDGER-SEALED-NAMESPACE-001`; readers refuse unsealed lineage writes). Store pins are filesystem identities, so in-place rewrites by a filesystem-level writer and platforms without file identities remain outside the boundary (SECURITY.md 14.1).

### Semantic handles and H0–H4 hydration

The FSS-210 deterministic reference slice is implemented:

- immutable `SemanticHandle` identity over the exact subject;
- independently versioned descriptor digests for delivery policy and availability;
- contiguous H0–H4 hydration ladders;
- exact per-level capability and full-vector cost maps;
- distinct privacy class and transform identity;
- typed available, superseded, deleted, expired, corrupt, privacy-transformed, and not-observable states;
- exact `HydrationRequest`, `HydrationArtifact`, `HydrationReceipt`, and `HydrationResponse` contracts;
- deterministic reference descriptor/artifact catalog;
- exact descriptor lookup rather than silent “latest” substitution;
- capability, privacy, H4-purpose, and resource enforcement;
- explicit lower-level downgrade only when permitted;
- proof-root closure and exact progressive continuation;
- tamper, rebinding, cursor-misuse, deletion, expiry, denial, downgrade, and deterministic-replay tests;
- external-consumer coverage of the public `fss-core` API.

FSS-210 remains **in progress**, not complete. Machine schemas/registries, persistent custody and retention proofs, every public surface, fault schedules, aggregate qualification, and GATE-115 evidence remain outstanding.

### Session symbols and hydration validity (DOC-034, in progress 2026-12-19)

Cached and source-backed hydration now reject a request naming a different session without changing the alias owner's clock or lease. Unknown, wrong-principal, closed and expired sessions return `Unavailable`. A mismatch with a live session of the same principal returns `StaleAlias` without inspecting the generation or slot. Retry with an authorized handle bound in the requesting session at its current generation.

Descriptor replacement requires a later commit in the same lineage and ledger epoch. The adapter, schema, policy and privacy epochs must each stay equal or advance. A rejected update leaves the current descriptor and cache unchanged. A valid update makes an old exact request stale. Session checkpoints retain the v1 encoding and reject duplicate descriptor slots or malformed handle identities on sealing and recovery.

The agent lane runs `session_source_hydration_contract`, `hydration_catalog_contract` and `hydration_cursor_lifecycle`. Run the focused regressions with `cargo test --locked -p fss-reference --test hydration_catalog_contract --test session_source_hydration_contract -- doc_034_`. Public compact alias projection, semantic zoom across transports, cancellation and reconnect qualification, and complete GATE-115 evidence remain open.

### Event explanation and expansion (FSS-223, in progress 2026-12-19)

The AOP-011 reference path verifies the orientation publication, contract basis, ledger and effect position before disclosing a selected event. It requires one matching retained revision and one expansion slot. The Rust `EventHydration` row now includes the publication root. Callers constructing rows directly must supply that root, which can differ from the revision digest for legacy manifests. Rebuild the orientation on a mismatch. A missing expansion for a published event is an error. Only a matching snapshot and catalogue that both lack the event yield an unknown lookup.

An event receipt includes the selected section's proof roots, evidence and contradictions cited by its claims, and evidence of its possible worlds. This includes the retained record and witness for a certified rejection. The existing receipt encoding sorts and deduplicates these roots. Receipts missing dependencies must be recomputed from verified metadata. The revision handle retains its prices and the coverage reference conveys no new authority. If observer disclosure rules withhold detail, the full event cannot be returned. The reference API returns `OrientError::EventDetailRestricted` and the CLI reports `ERR-AUTH-DENIED-001` with redacted knowledge state.

This covers direct event dependencies. General decision graph pruning, all transport projections, fault schedules and full cost qualification under COST-EXPLAIN-001, DRIFT-017 and GATE-115 remain open.

### Operator mask inventory (PRIVACY-TRANSPARENCY-001, in progress 2026-12-19)

The CLI and MCP privacy mask inventory reads selected policy heads from one verified history.
It refuses unreadable current policies, including those for sensors without separate observations.
The additive `coverageImpact` field uses the declaration preview's rectangle union. See
[PRIVACY.md §10.1](PRIVACY.md#101-inspecting-a-declared-mask-reference-unqualified) for the pixel
counts and the limits on absence claims. The retained policy format and approval digests are unchanged.

The focused checks are `cargo test --locked -p fss-reference --lib -- ingest::privacy_mask::`
and `cargo test --locked -p fss-cli --test operational_mcp_targets_contract -- mask_inventory`.
Bead `fss-x4a.26.22` remains open for recording and audio evidence, schedules and pause,
retention and external copies, processing and identity expiry, access and deletion, and
qualification of role and zone projection across transports.

### Signed graph changes (ALG-ZSET-001, in progress 2026-12-19)

The graph engine and durable replay consolidate contributions to each key before checking
the signed 64-bit limit. For example, a commit containing `MAX, +1, -1` for the same edge
produces one change of `MAX` in any order. Removing both arcs of a two-hop path retracts
its support once. The three join terms can exceed the limit individually and cancel.
Subtracting two minimum weights gives zero, while negating a minimum weight still fails.

Only the temporary sums use checked 128-bit arithmetic. Stored weights, signed deltas,
tuple ordering, encoding and witness identities stay the same. A net change or stored
weight outside the allowed range still fails before a replay watermark or standing state
advances. Retry from the last verified commit after reconciling the input.

Run `cargo test --locked -p fss-graph-algorithms -p fss-projection-store --test atlas_completion_certification --test fss_163_standing_predicates_contract --test graph_rebuild -- zset_boundary`
for the boundary cases. The CLI contract test `graph_analyze_cli_contract` compares changes
from an explicit prior commit against cold reads of coverage, evidence, device failure,
archive and plan projections. It checks the emitted base and degree records.
Run `python3 scripts/e2e/graph_rebuild.py` to compare 20 durable prefixes against
the independent incidence model. The graph runners accept records on one test output
stream, including stderr from a remote worker. Split streams fail verification.

Bead `fss-x4a.23.53` still requires qualification across all ten
registered projections, including generation and privacy checks, resource costs, and
the INT-FNX-001 and WP-170 evidence.

### Observer window compatibility (RC-51, in progress 2026-12-19)

The policy check now requires each of the eight observer window v1 tags to have
one stable ID, its registered producer and derived metadata authority. It also checks
which Rust module emits each tag. A duplicate row, a different producer or an extra
emitting module fails admission even if the tag name is unchanged.

The focused checks are `python3 -B -m unittest discover -s tests -p test_check_policy.py -k observer_window`
and the `observer_event_catalog_contract`, `agent_report_catalog_contract` and
`report_catalog_query_cli_contract` Rust suites. The window and complete cursor
formats remain distinct. See [catalog continuation](docs/AGENT_REPORT_CATALOG.md)
for the historical complete-mode compatibility rule.

The published baseline at `5381deb43` lacks the eight registrations and has four
manifest discrepancies. Proofs for a patched archive cannot establish compatibility
of that unchanged revision. RC-51 remains open for integration and clean qualification.

## Qualification currently represented in the repository

The repository contains executable policy, Rust, agent-reference, manifest, dependency, and release-assembly lanes. The implemented Rust contracts include focused unit, integration, adversarial, durability, replay, effect-fault, situation-projection, meaningful-delta, continuation, compression, and hydration tests.

The agent lane now runs the core investigation, value-of-information scheduler, CLI and MCP contracts together for `TEST-AGENT-CASE-001`. The case constructor rejects repeated discriminator subjects and unmatched outcomes before hashing. The verifier checks named assertions and seven replayed decisions, including the protected alternative, shared and compromised failure domains, exhausted budgets, stop rules and a stale anchor.

For a focused diagnostic, run `bash scripts/lanes/agent.sh --only-case --receipt-dir <fresh-dir>` and replay the output with `bash scripts/lanes/agent.sh --verify-case-log <fresh-dir>/agt-05b-test-agent-case-001.log`. This produces no full-lane receipt. Full qualification still requires `scripts/qualify.sh --lane agent` on the controlled snapshot, cancellation and resource evidence, and proof consumption by `GATE-115`.

A passing developer run demonstrates the exact checked tree only. It does not by itself establish production claims, hardware interoperability, model quality, privacy compliance under every deployment, or aggregate release qualification. Those require retained lane receipts and the declared qualification roots.

## Work packages still materially open

### Production runtime and boundaries

- Asupersync-owned production service topology, cancellation/drain evidence, and bounded concurrency across all processes.
- Native camera discovery, transport, codec/media, calibration, archive, drone, notification, and vendor-boundary implementations.
- Persistent FrankenSQLite/FrankenFS/ATP integration beyond the deterministic in-process reference stores.
- Production pure-Rust model runtime, package verification, generation management, batching, calibration, and fallback.
- Certified graph/search kernels and incremental graph intelligence (19 families are implemented and oracle-certified, see "Graph intelligence" above; the other 8 registered algorithms, retained-record projection builders beyond `SensorCoverageGraph` / `EvidenceClaimGraph`, and every graph qualification lane remain open).

### Agent operating system

- Durable mission/objective/session/workspace stores and complete state machines.
- Session-local symbol tables with stale-alias recovery and non-disclosure.
- Attention frontier, investigation/hypothesis workspace, information-value acquisition, contingent planning, execution episodes, outcome attribution, and learning promotion.
- Multi-agent work claims, leases, transfer, duplicate-work prevention, cancellation, and orphan-obligation recovery.
- First-class binding of every context-pack expansion reference to a published semantic-handle descriptor.
- Equivalent typed payloads and decision digests across Rust API, CLI, MCP, TUI, reports, subscriptions, and handoffs.

### Security, privacy, retention, and deletion

- End-to-end capability/privacy projection over every hydration, export, retention, and effect path.
- Automatic retention-policy application, graph-complete deletion beyond local retained imports (remote archive, replicas, indexes, agent memory), and cryptographic erasure. Local deletion closure (import, sensor or event scope) with a completion record, and owner evidence holds with minimum-retention deadlines, exist.
- Secret-bearing boundary isolation, key management, audit export, incident response, and recovery drills.
- Complete stale/rollback/downgrade and one-version-universe enforcement across deployed binaries and stored objects.

### Qualification and release

- Remaining deterministic reference, property, metamorphic, differential, fault, crash, cancellation, lost-acknowledgement, disconnect, multi-agent, pressure, migration, upgrade, rollback, and full mission rehearsals.
- Complete `TEST-AGENT-*`, adapter, model, graph, storage, security, privacy, and performance families.
- QL-AGENT aggregate thresholds for correctness, calibration, hazardous-action rate, evidence use, handoff continuity, operator burden, and full resource cost.
- GATE-115 agent qualification and the later native platform/release gates.
- Locally produced, root-last GATE-120 release qualification root.

## Requirement-status guidance

- **Implemented reference slice:** deterministic code and focused executable tests exist for the named semantics.
- **In progress:** important acceptance dimensions remain, such as schemas, other surfaces, persistent integration, fault evidence, or aggregate qualification.
- **Qualified:** every required lane has retained proof for the exact source, dependency, toolchain, platform, and artifact identity.
- **Released:** the complete local release root has been published after artifact custody, native matrix, canary, upgrade, rollback, and public verification.

No task should be closed solely because a neighboring type, schema, shared helper, or happy-path demo exists.

## Immediate optimal sequence

1. Finish FSS-210 schema/registry and context-pack binding without weakening immutable-handle semantics.
2. Implement the next session-oriented contract on top of exact continuation and hydration rather than inventing another cursor or expansion dialect.
3. Extend the reference mission rehearsal through typed hydration, handoff, stale descriptor, lost acknowledgement, and cancellation outcomes.
4. Establish cross-surface canonical payload equivalence before multiplying presentation-specific features.
5. Integrate persistent custody/retention and deletion proofs before claiming H3 source-evidence production readiness.
6. Accumulate retained QL-AGENT evidence and only then advance GATE-115 status.

## Known status limitations

- Repository integrity manifests must be regenerated whenever tracked source or documentation changes; a stale manifest is a repository-policy failure, not an ignorable cosmetic difference.
- Hosted workflow results are supplementary and may be queued or cancelled by concurrency. They are not substitutes for local retained receipts.
- The large bead graph encodes complete program acceptance. This document summarizes implementation state and does not override bead dependencies, registries, schemas, ADRs, or qualification gates.

## Retained ONVIF analytics v2 — scoped implementation (2026-10-27)

The FSS-046 local metadata-import subset now includes bounded VideoAnalytics frames,
object occurrences, coarse shape, vendor class candidates and explicit optional
transformations alongside events. `retain` and CLI imports default to
`gen:fss1:onvif-vendor-analytics-v2`. Explicit `events-v1` imports support old retries;
cold inspect/verify dispatch from the stored recipe and preserve frozen v1 bytes,
roots and opaque analytics semantics. V2 uses separate recipe/projection/notification
domains and source-bound frame identities. Unknown or mixed generation tuples refuse.

CLI output withholds supported private values unless `--include-values yes` is
requested. Biometric/identity extensions remain opaque, coordinates/classes remain
uncalibrated, and no tracking, coverage, absence or effect authority is created.
Successful durable import receipts survive late cancellation/deadline/finalization
errors with `post_commit_error`/`finalization_error` and suppressed optional values.
Stdout write/flush failures return nonzero and emit only the mandatory custody
receipt on stderr; ordinary reads never fabricate a durable-import receipt.
Independent v1 canonical fixtures and parser, custody, privacy and late-failure
regressions accompany the implementation; see `docs/onvif-metadata.md` for scope and
reproducible test commands.

On the pinned toolchain, direct exact-source suites passed: analytics 24/24,
events 21/21, wire 32/32 and output-failure handling 5/5. Integrated Cargo test
and check attempts were killed while compiling Asupersync. A narrower custody
build compiled its real dependencies but exhausted disk before producing its
runner; none of its 20 custody cases executed. Native custody/CLI execution and
integrated compilation remain unverified. This is not full FSS-046 qualification. Live subscriptions,
RTP metadata ingestion, physical-device/Profile M interoperability, calibrated
interpretation and aggregate release evidence remain outside this slice.

## Native ONVIF PullPoint capture — scoped implementation (2026-10-28)

The FSS-046 acquisition subset now has an explicit Linux-native
`fss-onvif-metadata capture` command: one finite Create/PullMessages/Unsubscribe
lifecycle, independently pinned literal peer/HTTP authority/service subtree,
optional exact-realm HTTP Digest, fresh logical WS-Addressing request identities,
and a cleanup time/step reserve. Read-only media routes cannot authorize event
subscriptions. Complete empty and duplicate-bearing responses are retained before
the next poll; earlier durable batch handles survive later transport, custody,
cancellation or cleanup refusal. Output distinguishes NotCreated, Indeterminate,
Active and confirmed Unsubscribed and preserves bounded receipts on stdout failure.

Live custody uses its own recipe domain, the frozen event projection, both request
identities and ordered local Create/poll intervals. Each retained batch includes
the exact Create SOAP as a fourth immutable child. Cold reads verify both source
bodies, correlations and exact ledger custody. File-import v1/v2 bytes and the
analytics-v2 default remain unchanged. Device-event subscriptions have no profile
filter: profile pins remain owner attribution, and no coverage/absence/identity
or effect authority follows from vendor notifications.

Exact production-source validation passed: 16 real-TCP PullPoint contracts,
23 existing ONVIF onboarding contracts, 14 HTTP unit tests, 5 UsernameToken
contracts and 117 RTSP contracts. The PullPoint tests exposed and now cover a
serializer action-dispatch omission. A separate exact-source canonical/source
harness passed 10 tests (6 recipe/source checks plus 4 shared wire checks),
including frozen v1 fixtures, unchanged v1/v2 encodings and live request/time/
correlation binding. The coordinator's fixture sink proves transport/control
behavior, not durable deployment publication. The expanded 25-case deployment
custody suite and native CLI were not executed: full-reference code generation
and real Asupersync compilation remain resource-blocked in this environment.

Remaining material limits: the CLI has no standalone durable control receipt if
Create succeeds but zero batches reach custody; network deadlines and batch
admission do not preempt every synchronous reference-storage checkpoint;
continuous renewal/reconnect recovery, HTTPS/UsernameToken in this capture lane,
RTP metadata and physical-device/Profile M qualification remain unfinished.
FSS-046 remains open. See `docs/onvif-metadata.md` for executable commands and
precise failure/reconciliation behavior.

## Retained ONVIF holds and deletion (2026-10-28)

Verified ONVIF metadata imports now join import/sensor/event deletion closure and
evidence holds through the existing lifecycle owner. Candidate publication names
never establish membership: exact retained source, projection, manifest and owner
sensor binding must verify. Active holds, shared objects, exact approvals and
crash-resumable deletion keep their existing semantics.

Metadata reads and publication retries consult durable deletion authority before
serving or staging content, including incomplete unlink operations and metadata
removed as another import's derivative. A different owner binding cannot restore
a deleted recipe/source/projection/root. Native PullPoint imports additionally
fence their retained Create/subscription response. File v1/v2 and native recipe
bytes remain unchanged.

Seven new contracts cover holds/release, restart, wrong approval, tombstone crash
cuts, cross-binding resurrection, mixed scopes/shared bytes, counterfeit custody,
derivative deletion, native subscription-source reuse and vendor-claim scope isolation.
The lifecycle boundary returns only a verified owner-bound sensor; deletion and hold
effects cannot inspect vendor cognition or derive approval from it. The contracts are formatted and
reviewed but remain unexecuted because full-reference dependencies cannot be built
within the current environment. This closes the retained metadata lifecycle gap;
it does not add remote/device erasure or continuous subscription recovery.

## Native metadata storage admission — implementation follow-up

`ReplayCx` and its I/O authority can now carry a borrowed live owner callback using a default generic parameter, preserving existing replay callers. Native metadata import and inspection attach the current request scope. The first cancellation, deadline, capability, budget, reentrancy or unwind refusal closes admission permanently across context and I/O-authority views. Known durable receipts survive post-commit refusal, with original owner errors retained and optional private values withheld. The bridge covers cooperative replay/publication checkpoints; it does not preempt a running syscall.

Nine exact-production context/publication tests passed on the pinned toolchain against genuine core, ledger, object-spool and publication implementations, including borrowed callbacks, explicit authority, sticky refusal, recursion, unwind and concurrent access. Twelve repository regressions were added; three full deployment/metadata contracts remain unexecuted. A genuine low-memory Cargo metadata check was killed while compiling real Asupersync; full CLI integration remains unexecuted. No whole-workspace or release qualification is claimed.

## Durable PullPoint control and restart recovery — library implementation (2026-10-28)

The native coordinator can now acknowledge a durable Create intent before connection admission, retain the exact Create SOAP and scoped endpoint before polling, and retain an exact Unsubscribe response with the original parent custody. Zero-poll failure no longer has to lose its subscription source. A cold intent or exact storage retry never grants remote redispatch. The cleanup-only API accepts an independently current owner, sends no Create/PullMessages, rejects reuse of the original Create MessageID before connecting, and preserves the observed remote cleanup state if subsequent terminal storage refuses.

Progress callbacks distinguish a known durable receipt from a refusal to continue. A committed batch and its counters survive a storage-budget refusal; polling stops while independently admitted cleanup remains available. All prior control and event handles survive later cancellation, deadline, publication, cleanup or request-retirement failures.

Bounded control discovery checks both visible roots and canonical ledger references, preserving distinct observations and refusing unexplained missing/corrupt/unledgered records. Existing holds, sensor/import deletion, derivative closure, and tombstone-first restart rules now cover intent/Created/terminal custody; only native-proven deletion permits catalog omission. New durable control records require explicit namespace-correct matching RelatesTo; older optional live-parser behavior remains unchanged. Historical receipts never establish current remote activity or fresh effect authority.

Executed validation: all 28 native TCP coordinator contracts passed against unchanged production coordinator/HTTP/client/SOAP/RTSP source and genuine core/ledger/TUTK plus selected real spool/publication implementations, including twelve new crash-window, cancellation, post-commit, strict-correlation and cleanup-only regressions. Twenty-nine deployment custody/deletion contracts were added and formatted but remain unexecuted. Full Cargo compilation was killed in real Asupersync before project diagnostics; no full workspace, CLI, physical-device or Profile M qualification is claimed. FSS-046 / fss-x4a.11.4 remains open for continuing recovery/qualification work.

## Executable PullPoint recovery commands (2026-10-28)

Native capture now uses the durable control callbacks and progress receipts above. It reports separate intent, Created and Unsubscribe identities/roots, retains Create source before the first poll, stops polling after a post-commit storage refusal, and preserves every known handle outside request retirement and output. Exact existing intent custody never authorizes another Create dispatch.

The CLI adds `control list`, `control inspect` and `control unsubscribe`. Cold listing verifies a complete bounded catalog (default 64, maximum 1024); inspection verifies an exact kind/identity and optional root. Cleanup requires a mandatory selected Created identity/root, fresh explicit owner/plaintext/Unsubscribe approval, matching independent sensor/device/profile/peer/origin/path/subtree/generation pins, current credentials/entropy and a new receive origin. It sends no Create or PullMessages. Its report separates historical remote cleanup success from durable terminal custody and preserves known receipts on failure.

Catalog storage allowance now includes the complete three-root ancestry of every terminal record, while retaining finite history, record, byte, report and time limits. Human reports contain hashes and observed state, with current remote state explicitly unknown. Local deletion of these receipts does not unsubscribe a device.

Validation: seven pure cleanup/capture plan tests passed against the complete production Plan/AuthPlan and actual CLI validation helpers with genuine core/reference protocol dependencies. They cover explicit fresh approvals, action isolation, selected identity/root binding, exact/default canonical arguments, authentication parsing, invalid handles and unchanged legacy capture approval. Independent source reviews found no concrete API/borrow or receipt-preservation defect in capture/control integration. Rustfmt parsed the changed CLI sources. These results do not replace a full CLI runtime or deployment-custody run: Asupersync compilation was SIGKILLed before project diagnostics, and the 29 new deployment custody/deletion contracts plus three bridge/deployment contracts remain unexecuted.

Follow the executable recovery examples and failure semantics in `docs/onvif-metadata.md`. Automatic renewal/reconnect, HTTPS/UsernameToken in this capture lane, RTP metadata and physical-device/Profile M qualification remain open; no full FSS-046 completion or release qualification is claimed.

## Bounded PullPoint renewal with durable custody (2026-10-28)

Native capture now supports explicitly approved `--max-renewals 1..4`; omission
keeps renewal disabled and preserves the existing capture approval bytes. Renewal
uses the original subscription route and requested lifetime, reserves cleanup
time/steps, and cannot extend the original session deadline or poll count. It
requires a new logical request identity and a durable intent before dispatch.
The batch-only library API refuses renewal because it cannot acknowledge control
custody. No renewal failure triggers a new subscription or an automatic retry of
an ambiguous request; one explicitly challenged HTTP Digest retry remains bounded.

Successful and unusable complete renewal responses have immutable, independently
inspectable receipts. HTTP refusal, wrong content type, malformed or uncorrelated
SOAP, and missing completion-clock observations retain their complete private body
without activating a lease. Transport loss leaves the prior intent unresolved.
Progress preserves known durable handles and successful observations across a
late refusal, while stopping further polling. Metadata batches remain linked to
the original Create source and request identity.

`control list` and `control inspect --kind renew-intent|renewed` cold-verify the
exact renewal-attempt parent, original Create ancestry, source, root and ledger.
These records participate in existing sensor/import deletion, holds and
tombstone-first recovery, including unusable response bodies. Reports disclose
hashes and historical observations; current remote state remains unknown.

Eight new native TCP regressions, four durable-custody regressions, two lifecycle
regressions and two CLI admission regressions cover the new contract. Twenty-four
existing exact-source PullPoint wire tests passed on the pinned toolchain.
Rustfmt and scoped whitespace/registry checks passed. The full locked, offline
Cargo check of `fss-onvif-metadata` was killed with SIGKILL while compiling genuine
Asupersync metadata, before reaching project diagnostics; the new native runtime
and deployment suites therefore remain unexecuted at this checkpoint. No full
workspace, device interoperability or release qualification is claimed. Continuous
capture/reconnect, stable owner operation
IDs for ambiguous Create recovery, HTTPS/UsernameToken and RTP metadata remain
open. FSS-046 / fss-x4a.11.4 remains open.


## Retained calibration residual monitoring — scoped implementation

`fss-event calibration monitor` now connects the native frozen-pose monitor to exact retained
JPEG/AVC/HEVC localization custody, original hash-pinned calibration input and a current camera
adoption. It replays the actual native decoder, privacy handling, feature extractor and atlas
matching, then measures those features against the frozen adopted pose. A newly fitted pose
cannot conceal drift by becoming the comparison baseline. Original fit and atlas-reference
exposures/pixels are refused. Exact sensor, image, model, twin, atlas and adoption pins must agree.

The bounded observation reports `pass_under_policy`, `contradicted` or `indeterminate`, with
capture interval, residuals, support, image span and work accounting. Preview publishes nothing;
explicit approval retains the observation, original calibration/input bytes and the complete
native localization replay graph. `monitor-replay` reproduces it without external source files.
Historical replay checks adoption at the observation's publication prefix while still enforcing
current source and privacy custody, so later owner withdrawal does not erase the audit path.
It reports this historical scope explicitly and grants no present calibration currency.

A contradiction recommends a separately approved owner withdrawal using `residual_drift` and
the exact same-sensor evidence capsule. No monitor response automatically changes adoption,
geometry, coverage, calibration generations or effect authority. Existing calibration v1/v2 and
localization receipt bytes remain unchanged. This first slice requires undistorted pinhole
calibration and the retained-localization v1 flat-source scope, and measures one recorded exposure.
Continuous scheduling, physical camera-movement diagnosis and site accuracy remain open.

Validation: the exact production replay-recipe codec test passed against the real `fss-core`
library. Native retained-JPEG lifecycle, original-input compatibility and CLI pin/argument
contracts are added but remain unexecuted because the full reference/runtime build is blocked by
shared memory pressure. Formatting and source checks do not establish integrated execution or
release qualification. See `docs/RETAINED_CALIBRATION_MONITOR.md` for the executable workflow.


## Durable ONVIF cleanup attempts and terminal reconciliation — scoped implementation

Recorded capture and explicit cold cleanup now publish an Unsubscribe intent before dispatch,
binding the original Created receipt, current route/approval, fresh logical request, exact SOAP
request digest and verified cleanup-state witness. Exact custody retries cannot redispatch;
another explicit attempt requires fresh review, request identity and approval. Complete final
HTTP responses reach raw outcome custody before success interpretation, including malformed,
empty, refused and uncorrelated bodies. Transport-admitted completion and known durable handles
survive later clock, cancellation and storage refusals.

`control inspect --kind created` reports the current cleanup witness. `control unsubscribe`
requires it through `--expected-control` and binds it into a separate v2 owner approval. Known
successful raw outcomes or existing successful v1 terminal receipts return `already_unsubscribed`
before credentials, entropy or network work. A missing final marker therefore cannot cause a
second request. A targeted bounded history query verifies selected source closures, with at
most 1024 catalog records and 64 cleanup attempts. The existing hold/deletion owner handles
both new record kinds; deleted custody remains unavailable to reads and exact retries.

Existing successful control formats, metadata recipes, mandatory correlation, bounded renewal,
network ceilings and explicit legacy batch-only capture compatibility remain unchanged. Raw
Create outcomes before semantic validation, stable owner operation IDs for ambiguous Create,
continuous capture/reconnect and device qualification remain open; FSS-046 stays open.

Validation: 24 exact current-production PullPoint wire tests passed with the pinned compiler.
Eight new native TCP regressions, seven new deployment custody/lifecycle regressions and CLI
control-witness admission cases are added but unexecuted under the full-reference build resource
constraint. Scoped formatting, source review and manifest checks do not substitute for that
integrated execution or physical-device qualification. See `docs/onvif-metadata.md` for recovery.

## Stable native ONVIF capture operations and explicit durable authority (2026-10-28)

`fss-onvif-metadata capture --operation-id ID` now consumes a stable owner operation in the existing effect journal before a fresh Create intent can permit network dispatch. Site plus supplied ID determines the internal key; changed owner, effective route/authentication scope, attribution pins or capture limits conflict at that same key. Fresh receive origins, MessageIDs and argument ordering cannot obtain another dispatch. Only the newly reserved live guard can commit, after exact wire intent custody and a fresh observed commit time. Every existing state refuses reuse, including a pre-dispatch crash's Prepared state. The source-free fence survives native ONVIF source deletion.

`control operation --operation-id ID` inspects the fence locally without credentials or network access. Optional `--minimum-journal-root` requires an independently saved root in verified bounded history. Full rollback before an unpinned reservation cannot be detected from that old snapshot alone. Fence snapshots express dispatch intent, while existing control custody owns Create/cleanup observations; the fence does not complete the generic effect obligation or assert current remote state.

The underlying explicit-authority Prepare transition is additive tag 6 under current V3 journal records; prior tags/default preparation behavior remain unchanged. Explicit retries bind the complete intent, authority, obligation and terminal predicate before append. Runtime recovery continues to reject generic preparations outside its richer bound-preparation envelope.

Validation: the pinned compiler built the complete actual fss-core crate and all 169 unit tests passed, including 13 effect tests. The current production-source PullPoint wire target also passed all 24 tests. New real-file durable authority, source-free fence/deletion/cancellation, runtime envelope, CLI argument and native custody-hook tests were added and statically reviewed. Those reference/runtime/CLI targets remain unexecuted: the genuine Asupersync dependency build was killed previously, no usable compiled dependency artifacts exist, and this session's ordinary filesystem remains full. No dependency facades, camera/Profile M qualification or full integrated release pass is claimed.

## Retained ONVIF vendor tracklets (2026-11-09, scoped implementation)

`fss-onvif-metadata tracks` now connects exact retained XML and RTP/native-capture
pins to bounded temporal groups of vendor ObjectId observations. Every accepted
frame and object retains its original source, document and position handles.
Named modules remain independent; source/generation changes, transport gaps,
missing observations, unknown lifecycle content, nonincreasing vendor timestamps,
excessive time gaps and coordinate changes split groups. Derived grouping never
upgrades vendor claims into physical identity, coverage, absence or event authority.

The existing-store owner reconstructs every requested source and the complete
projection twice under one cumulative indexed-read/work allowance, including
zero-analytics sources and current deletion checks. It checks the final durable
authority without reconciling pending effects. The CLI emits closed, bounded JSON
inside its original deadline/cancellation owner. Raw vendor strings are withheld
by default and require `--include-values yes`; exact source handles remain present.
No acquisition, model activation, event publication or external effect is added.

Executed with the pinned compiler: the production-source projector target passed
26 tests (22 focused cases plus four embedded wire tests), the production-source
JSON target passed 12 (eight focused cases plus four embedded wire tests), and
the existing analytics and wire parser targets passed 24 and 32 respectively.
Thirteen retained-owner tests, two CLI parser cases and three actual-process
tests are authored and source-reviewed but unexecuted. Both a genuine runtime
build and the smaller reference metadata check were killed by SIGKILL while
compiling unchanged Asupersync 0.5.0 under shared-host memory pressure, before
FSS source diagnostics. These results do not establish integrated execution or
physical-device/Profile M qualification. FSS-046 / `fss-x4a.11.4` and the broader
FSS-077 / `fss-x4a.15.2` remain open. See the
[command workflow](docs/onvif-metadata.md#group-retained-vendor-object-claims),
[contract](docs/onvif-vendor-tracklets-contract.md) and
[session handoff](docs/SESSION_HANDOFF_2026-11-09_ONVIF_TRACKLETS.json).

## 2026-11-09 — additive retained ONVIF lifecycle lineage and query

FSS-046/FSS-077 now have an independent bounded ObjectTree/Behaviour interpretation,
source-linked lifecycle relationships over unchanged tracks-v1, and the native
`fss-onvif-metadata lifecycle` JSON command. Rename/Split/Merge/Delete endpoints
retain exact original occurrence handles and explicit observed/unresolved/conflicted
states. Idle/Removed and deletion/reuse remain separate vendor claims; frozen-v1,
SOAP, empty, rejected and zero-document sources are all retained in receipts.
Both complete source/analysis passes share the original read/work allowance and
final authority checks. Existing parser and tracklet encodings remain unchanged.

The production parser target passed 28/28 (24 new plus four embedded); the actual
production-source lineage/JSON target passed 32/32 (28 new plus four embedded).
Fourteen native owner, two CLI parser and three actual-process regressions are
authored but unexecuted. Genuine Asupersync compilation had received SIGKILL,
then a temporary execution outage was recovered. Pinned rustfmt/whitespace checks
and a fresh lifecycle32-test rerun passed; native integration, standard JSON Schema
validation and release qualification are not claimed. The native
owner/seam/CLI and process fixtures received independent source review. Full
FSS-046/FSS-077 beads remain open. See
[the lifecycle guide](docs/onvif-vendor-lifecycle.md) and
[the session handoff](docs/SESSION_HANDOFF_2026-11-09_ONVIF_ANALYSIS.json).

## 2026-11-09 — source-verified raw vendor zones

Added `RetainedZones` and `fss-onvif-metadata zones`: explicit raw-coordinate
rectangles pinned to exact source scope, module and both transformation declarations.
Exact decimal outward rounding, declared margins and complete occurrence×zone and
frame×zone matrices preserve boundary/unavailable evidence. Observed side changes
name original tracklet/occurrence handles; they imply no calibration, capture clock,
dwell, coverage, absence or physical identity. Policy JSON and report schemas are
closed; semantic policy and exact input bytes have separate committed identities.
Both source/projection passes share the existing indexed-read/work allowance.

The pinned actual production-source zone/parser/geometry/renderer target passed
24/24 (20 new plus four embedded wire tests). Seven native owner, two CLI argument
and three actual-process tests are authored/source-reviewed; both zones and
tracks/lifecycle process harnesses typechecked against genuine core. Native
owner/complete CLI execution remains unestablished after the earlier genuine
Asupersync dependency SIGKILLs. Recursive pinned formatting/module-resolution
checks found and fixed explicit child paths in tracks/lifecycle/zones wrappers
and now pass. No native or release qualification is claimed, and broad
FSS-046/FSS-077 beads remain open. See
[the zone guide](docs/onvif-vendor-zones.md) and
[the consolidated handoff](docs/SESSION_HANDOFF_2026-11-09_ONVIF_ANALYSIS.json).

## 2026-11-09 — canonical read-only ONVIF analysis owner

`agent_onvif::query_onvif_in_deployment` now connects retained XML and RTP sources
to the existing AOP-005 query context for tracks, lifecycle and raw-coordinate
zones. Shared frozen reconstruction preserves original source recipes, parser
generations and retained-owner output identities. One genuine `PinnedClosureReader`
verifies every selected root and child in two complete passes under cumulative
read/work limits, including empty or rejected sources; metadata-only deployment
observations bracket the source analysis and require matching history, effects,
layout and committed deletion authority. The path takes no writer lock, performs
no publisher recovery and can coexist with an active deployment writer.

The complete semantic projection preserves original source/frame/object/tracklet
handles, lifecycle endpoint/support/conflict evidence and zone uncertainty. Raw
vendor strings, timestamps, UUIDs and coordinates are withheld. Every selected
data row is counted; a result exceeding the requested 1..32 rows refuses as a
whole. Recomputed digests do not imply a retained publication, physical identity,
absence, calibrated occupancy, source hydration or an external effect grant.

Pinned genuine native execution passed all 12 new public-API tests and seven shared-source custody unit tests, plus the
existing retained tracks/lifecycle/zones suites (13/14/7): 53 tests total,
including actual XML/RTP parity, writer coexistence/no writes, pending effects,
selected-source deletion/tampering, complete-row refusal, exact/minus-one bounds,
cancellation admission and callback-induced authority changes. Canonical CLI/MCP checks are recorded separately in the
[typed handoff](docs/SESSION_HANDOFF_2026-11-09_ONVIF_AGENT_QUERY.json).
Developer serial compiler/MIR settings and package codegen256 enabled this
native run under host memory limits; they are not release qualification.
The final synchronous metadata reconstruction is bounded but not interruptible;
direct callers apply late-cancellation delivery gating. Broad FSS-046, FSS-210,
FSS-235 and FSS-242 beads remain open. See the
[read-only query guide](docs/ONVIF_AGENT_QUERY.md).

## 2026-11-09 — canonical ONVIF queries through CLI and MCP

`fss query --target onvif --analysis tracks|lifecycle|zones` and the existing MCP
`query` tool now expose the genuine read-only retained-source owner. They share
one closed parser and canonical query/case renderer. Ordered exact source pins
are inline JSON; zones require an explicit inline policy whose semantic identity
is independent of object-key order. MCP fixes deployment scope and principal at
launch and rejects scope overrides, source/policy file indirection, raw-value
disclosure, historical selectors and continuation. Other targets retain their
original closed grammars.

The existing response/cognitive envelopes carry all selected source and analysis
rows together with protected deployment knowledge, obligations, evidence handles
and read affordances. Existing verified source roots are H0 metadata handles;
transient analysis digests are proof pointers without derived publication or
hydration authority. Unknown/conflicted/barrier evidence remains visible. The
complete outer response must fit 256 KiB, and the cooperative 60-second deadline
is checked after rendering. Byte/work/row/output or authority failures never
release a truncated success.

Selected execution passed 427 tests: 337 ordinary core/model/parser/projector
baseline checks and 90 genuine native checks (53 source/owner/API, 5 canonical
CLI, 16 MCP, 4 standalone arguments and 12 actual-process tests). The process
suites use the exact checked-in tests, genuine Cargo-built executables and matching
pinned libraries. Canonical responses agree byte-for-byte; pending effects and
full deployment file trees remain untouched. Formal Draft 2020-12 checks passed
for three schemas and all 188 selector instances. Exact commands, artifact/log
identities and resource settings are recorded in the
[typed handoff](docs/SESSION_HANDOFF_2026-11-09_ONVIF_AGENT_QUERY.json).
The new selector, digest domains and semantic boundaries are registered.
The repository-wide semantic-plane check still fails on unrelated modules/registry
drift, with no findings on this session's changed paths; no full qualification
claim is made. See the [CLI/MCP guide](docs/ONVIF_AGENT_QUERY.md#canonical-cli-and-mcp).
