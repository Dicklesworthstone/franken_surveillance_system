# Durable control retries and guarded retention

## Control request contract

The typed operational camera-supervision executor and MCP `plan`/`commit` route use
durable keyed daemon intake. This is an admission and retry contract. A queue receipt,
dispatch boundary, or subsystem return does not prove the physical or semantic outcome.

A preview returns both `approvalDigest` and `idempotencyKey`. Preserve both with the
original operation, target, deployment and principal. Commit requires the explicit key.
It does not regenerate a key from the current ledger anchor, because that could turn
a retry after unrelated writes into a second intended operation.

For example, these are MCP tool argument objects:

```json
{
  "intent": "camera-supervision",
  "op": "snapshot_camera",
  "camera_id": "sensor:front"
}
```

Pass the exact returned values to `commit`:

```json
{
  "intent": "camera-supervision",
  "op": "snapshot_camera",
  "camera_id": "sensor:front",
  "approval_digest": "<exact approvalDigest returned by plan>",
  "idempotency_key": "<exact idempotencyKey returned by plan>"
}
```

The placeholders above must be replaced with the returned nonzero SHA-256 digests.
The launcher supplies deployment-root, principal and capability authority. MCP arguments
cannot override those values.

The default preview key is deterministic over the deployment-root digest, principal,
complete input ledger anchor and approval under
`fss.ops_targets.camera_control_request.v1`. Repeating an identical preview at the
same anchor returns the same key. For a distinct intentional operation at an unchanged
anchor, supply a distinct explicit `idempotency_key` during preview and retain that
key through commit. A new key is not a way to recover a lost reply.

The daemon binds each key to exact operation, target, approval, principal and normalized
granted capabilities. Its verified journal header binds deployment, root and ContractBasis.
Connection and request IDs are correlations. Changing them does not create a new
operation; changing retained authority or intent under the same key refuses.

### Interpreting results

| Result | Meaning | Next action |
|---|---|---|
| `queued` or `accepted` | The daemon acknowledged this admission. | Observe the owning subsystem's evidence to establish the result. |
| `replayed`, `never_started` | The original admission exists; no dispatch boundary is retained at this observation. | Inspect progress. If recovered, it remains inert. |
| `replayed`, `dispatch_started` | A durable fence preceded possible subsystem execution. | Reconcile the original operation; its result can be unknown. |
| `replayed`, `subsystem_returned` | The subsystem returned to its caller. | Verify the subsystem's own postcondition and evidence. |
| `replayed`, `cancelled_before_execution` | The owner retained cancellation before subsystem execution. | A distinct future operation requires a distinct explicit intent and key. |
| `replayed` with `outcomeReceipt` | The original executing owner retained a specific historical postcondition. | Inspect `semanticOutcomeKnown`, `semanticCompletionProved` and the receipt; a refusal is a known result, not a successful effect. |
| `indeterminate` | Submission or its acknowledgement crossed an uncertain boundary. | Preserve the original key, approval and scope; repeat only that exact keyed request or inspect retained history. |

A successful replay returns the original `operationId`, retained `progress` and
`recovered` flag. It appends no admission, queues no command and grants no new execution
authority. Recovered entries are never automatically resumed, including entries that
were accepted but never dispatched. Retry inspection can resolve an existing key even
when fresh admission is blocked by queue capacity, shutdown or removal of its camera
from the current manifest.

A lost transport reply, mismatched response correlation, uncertain durable-history
refusal or post-submission cancellation is not reported as proof that no effect occurred.
The operational response retains its key, approval and original input anchor, uses
`outcome: indeterminate`, and records possible admission or dispatch. The registered
recovery class is `reconciliation_required`; same-request retry means the exact keyed
lookup/admission protocol, with no unkeyed fallback.

### Historical owner outcomes

An exact keyed retry can return an immutable `fss.daemon_control_outcome.v1` receipt.
The receipt binds the original operation ID, approval, exact camera scope and the
canonical head observed alongside the owner's postcondition. That head identifies
the observation context; it does not turn the separate control journal into evidence
ledger history or prove physical device state.

Manifest reload records one of `manifest_applied`, `manifest_unchanged` or
`manifest_refused`. An applied or unchanged result proves only the exact approved
configuration transition in that executing supervisor. Both the durable owner and
the operational client recompute the successful transition's approval from its
deployment, root and manifest pair. A refusal retains the previous active digest,
the parsed candidate when available and a closed reason. It does not claim success.

A snapshot with no available camera, no buffered frame or blocked retention records
`snapshot_unavailable`. A frame digest or a successful flush of some buffered GOP is
insufficient to certify custody of that exact requested snapshot. The executing owner
now drains the selected camera's bounded pending ring through its existing ingestion
cursor, flushes its GOP, and verifies the exact selected frame against the visible
canonical import, live pack root, retained metadata and encoded source bytes. Only a
complete match produces `snapshot_retained`, including generation, sequence, frame
index, source length and digests, original import sequence, and the exact observation
anchor. Repeated identical frame bytes cannot substitute another sequence. This is
historical encoded-source custody, without a future retention hold, image rendering,
or new physical camera capture claim. See [snapshot custody](DAEMON_SNAPSHOT_CUSTODY.md)
for verification bounds and refusal cases.

A local `stop_camera` now records `camera_stopped` only after its driver reports no
active acquisition session, sensor work has drained, the bounded pending source
ring has passed through its existing ingestion cursor, the final partial GOP has
been published, and a canonical offline liveness row is visible. The receipt binds
the original stream generation, whether the camera was already stopped, the exact
liveness record digest and its commit sequence within the observation anchor.
Disconnect returning alone is insufficient. A missing camera records the known
unsuccessful `camera_stop_unavailable` result; failure after a partial stop retains
dispatch uncertainty without inventing a successful receipt.

An independently approved stop of an already stopped camera settles any pending
source tail without inventing another coverage gap. An exact keyed retry instead
replays the immutable original receipt and performs no new work. After restart that
historical receipt cannot stop a reopened camera or certify its present state. This
contract covers the daemon's local acquisition session, not camera power, a physical
device command, a future recording prohibition, or the `daemon:all` shutdown scope.
A local `start_camera` now executes one bounded attempt through the existing
sensor reconnect/poll owner rather than merely queuing a deferred reconnect. It
retains `camera_start_connected` only if that owner reports exactly one active
acquisition session and reads an existing, non-offline canonical liveness row.
The receipt binds stream generation, whether acquisition was already active, the
liveness digest and its commit sequence. This is local transport admission only:
`continuity_verified: false` is explicit, and the normal two-frame readiness and
health checks still determine when coverage can be called streaming.

If the camera is absent, the original command records the known unsuccessful
`camera_start_unavailable`. If its bounded reconnect attempt does not establish
a session, it records the unsuccessful `camera_start_pending`; automatic backoff
may subsequently reconnect but cannot retroactively rewrite the original receipt.
A distinct start against an already active camera does not allocate a new stream
generation. Exact keyed replays—including after restart—perform no connection,
retry or present-state inspection. A partial failure before owner readback remains
indeterminate and fences blind redispatch.

Probe, scrub and whole-daemon shutdown controls continue to expose dispatch
progress until their own semantic postconditions are implemented.

A `trigger_scrub` command now captures the exact native bounded-pass outcome before
publishing its subsystem-return boundary. The additive `scrub_pass_observed`
receipt binds the native report digest, cycle number, whether that sweep cohort
finished, verified inventory fraction, defect count, object count and closed
clean/degraded/failed verdict. Its own historical observation anchor is read
after maintenance. Only a completed, stable clean sweep with 100% verified
coverage is counted as a verified-clean result. A partial/degraded pass and a
failed pass retain known non-success outcomes even if the maintenance function
returned normally. The failed pass also retains separate canonical repair
obligations; an outcome receipt is not a repair proof.

An error during maintenance may follow partial storage effects. Such requests
remain indeterminate without a successful report receipt and are not retried
automatically. Exact keyed replay returns the original bounded-pass evidence,
not a fresh scan or an assertion that later packs have been verified. The
control journal retains the report identity and bounded summary, not the
complete physical scan payload or any lifetime guarantee of healthy storage.

A `probe_detect` command now records the exact original perception-owner result
before marking its control as returned. An evaluated bounded batch retains its
model batch-receipt digest, admitted frame count, frames for which the ML stage
ran, detection-proposal count and decisions handed through the existing
canonical commit boundary. This is proof of model work and its acknowledged
commit boundary, not proof that any proposed physical event occurred:
`physical_event_verified: false` remains explicit.

A target camera absent from the owner, a selected ring with no admissible frame,
or a perception engine declining a result produce distinct
`probe_unavailable` historical refusals. The optional target scope is bound
to the original request; an all-camera probe has null target. Failures after
partial decision publication remain indeterminate and cannot be silently
redispatched. Exact keyed retries replay the same original model receipt or
refusal, without re-running inference against changed frames.

The operational result includes `semanticOutcomeKnown`, `semanticCompletionProved`,
`outcomeReceipt` and `outcomeReceiptDigest`. A known refusal sets the first flag true
and the second false. Missing receipts set both false. The original input anchor and
retry key remain unchanged; proof pointers include the receipt and its observation
roots. The decision fingerprint changes with the observed progress or outcome while
the idempotency key continues to identify the original intent.

Only the live original executor may append a receipt after its durable dispatch
boundary and before recording subsystem return. Admission reserves bounded capacity
for that additional record. Duplicate, mismatched and out-of-order receipts refuse;
an uncertain append fences the owner. A crash can leave a valid receipt with progress
still at `dispatch_started`, because the later return record is a separate boundary.
Recovered receipts are replayed exactly and never authorize execution. Recovery does
not fill missing outcomes from current state, and a retained successful reload does
not certify that its configuration is still active now.

### Compatibility and custody

The IPC addition uses request tag 7 and replay-response tag 9. Existing unkeyed control
request tag 4 remains byte-compatible. Keyed journal admissions use tag 5; legacy
unkeyed admission tag 1 bytes remain unchanged and readable. Unsupported handlers and
process-local owners refuse keyed operations.

Outcome-bearing replay responses use additive response tag 11; the original
tag-9 replay bytes remain unchanged. Durable outcome records use additive journal
tag 6. History inspection adds an optional nullable `outcome`, preserving older
diagnostic objects that omit it. Use a matching binary to read new outcome records;
older readers must refuse unsupported records instead of discarding them.
Within the outcome payload, additive postcondition tags 6 and 7 encode verified
camera stop and camera unavailability. Existing postcondition tags 1–5 retain their
canonical bytes.

An older binary cannot decode new keyed history records. Treat rollback and journal
migration as explicit custody work; do not delete the journal, discard its pin, or
replace a key to make a refusal disappear. The history inspection schema adds an
optional nullable `idempotency_key`: null denotes a legacy unkeyed admission, and
omission remains valid for older producers. Consumers should use the matching updated
inspection schema.

These changes do not upgrade legacy unkeyed callers, authorize resumed execution,
or provide physical device completion proof. Manifest reload has the stricter exact
generation contract below; its old generic approval is no longer fresh admission authority.

### Exact manifest reload approval

A `reload_manifest` preview requires a live daemon. The daemon reads its configured
manifest source with the existing bounded regular-file loader and returns
`activeManifestDigest`, `candidateManifestDigest`, `approvalDigest`, and the client
request's `idempotencyKey`. The approval binds deployment ID, deployment-root digest,
active manifest digest and candidate manifest digest under
`fss.daemon.manifest_reload_approval.v1`. Manifest identity is the complete parsed
canonical configuration, so JSON whitespace does not create another generation.
The caller cannot supply an arbitrary file path.

Commit and retry preserve the original approval and key. They do not silently preview
a new candidate or replace the approved generation. The daemon resolves a retained key
before reading the source again, including when the source has changed or disappeared.
A changed approval or authority under that key refuses.

Fresh admission checks the current active and candidate generations. Before applying
a queued reload, the supervisor reads one owned candidate snapshot and checks the
approval against both that snapshot and its actual active manifest. A changed candidate
or intervening reload refuses before changing live owners. The supervisor applies that
same parsed snapshot; replacing the file during application cannot substitute its bytes.
The existing hot-reload allowlist still refuses settings that require a restart.

Preview uses additive IPC request tag 8 and response tag 10. The response carries all
three digests, and the client verifies correlation and recomputes the approval for its
deployment and root. Fresh reloads require durable keyed intake; legacy unkeyed reloads
and generic operation-only approvals refuse. Retained historical keys remain inspectable
and inert after restart. A reload admission or subsystem-return receipt still does not
prove semantic completion; only a matching historical owner outcome establishes the
recorded transition. Inspect current status separately when the present active
generation matters.

The operational payload names `fss.agent_ops_intent_plan.v1` and
`fss.agent_ops_intent_commit.v1` predate this change. Their complete published payload
schemas and additive operation-profile registration remain open. The existing universal
envelope accepts these opaque payloads; consumers enforcing the operation registry's
narrower payload allowlist require that separate profile work. The new retry payloads
are not mislabeled as canonical ControlPlan or operation-receipt objects.

## Retention publication contract

The daemon obtains a `PreparedEviction` before canonical query retirement. Preparation
checks the exact deletion batch against current catalog references and tombstone reasons.
The per-store mutation fence then remains held while the daemon refreshes reference pins,
commits canonical retirement and commits the same prepared pack tombstones.

The daemon pin refresh includes retained import metadata: a foreign reference to that
metadata protects its source-media closure even though the metadata itself is retained
as permanent canonical history. A stale reference therefore refuses before changing
the canonical head or removing the footage row.

Catalog publication, supersession, root tombstoning, catalog compaction and interrupted
root cleanup acquire the same fence. Ordinary object appends and reads remain available
to the canonical combiner. Dropping preparation without committing changes no pack state.

The ledger and pack catalog still have separate durable boundaries. To recover an
interruption between them, each new canonical source retirement now commits an exact
bounded intent in the same proposal as its unchanged deletion payload. The intent is
content-addressed by the canonical object ID
`obj:retention-delete:v2:<intent digest>` and retained as metadata/witness input. It binds
the original plan digest, evaluation time, source digest, complete selected GOP catalog
descriptors, import metadata references, sensor/byte accounting and original reasons.
Every source group is complete; proposals contain at most 256 groups.

On reopen and before new maintenance planning, the daemon discovers intents only from
committed authority objects. It verifies their native encoding, payload target and
validity, then revalidates the exact catalog descriptors and current authority. It
reuses the original reasons under the catalog mutation fence. A committed prefix can
resume independently of an uncommitted suffix, without a second canonical deletion.
A missing query row, staged intent bytes or an old target-only tombstone cannot grant
this new recovery authority.

Current source or metadata holds, surviving direct or metadata references, and a newer
visible import defer cleanup. A superseded or substituted catalog descriptor refuses.
The entire shared-source group remains protected if any member is blocked, and the
older per-root cleanup path cannot bypass a pending group's protection. Canonical
projection metadata remains available for replay and is never included in media
reclamation.

Intent decoding is bounded to 256 roots and 256 KiB per source. Pending recovery is
bounded to 65,536 intents and 64 MiB total encoded intent bytes. Admission accounts for
both existing deferred work and the entire proposed pass before its first canonical
mutation. Exact identity is preflighted for the whole pass. An ambiguous submission
receipt fences further retention in that running owner until storage is reopened and
canonical history is replayed. Existing hold authority and format-specific graph
closure checks still apply.

The new `FSDR` v1 metadata format and v2 deletion object/request identities are
additive; the canonical `FSPP` deletion payload and existing catalog encodings are
unchanged. Older binaries do not implement this exact-intent recovery contract. Use a
matching recovery implementation; do not discard pending intent metadata to downgrade.

## Outcome verification and development handoff — 2026-11-28

This increment adds four wire-contract tests, four durable-journal tests, one runtime
snapshot-outcome test and four operational-client regression functions. Three existing
reload tests now assert exact applied/refused/unchanged outcomes, survival across
restart with a different active manifest, and inert replay after source removal.
The malformed client cases preserve the original retry key and input anchor.

**Passing component evidence:** a supplemental harness compiled the exact production
control, outcome, error, handshake, protocol, security, status, trace and transport
modules with actual `fss-core`, then ran the original test files unchanged:
`control_outcome_contract.rs` passed 4/4 and `ipc_wire_protocol.rs` passed 6/6.
It introduced no mocks, runtime substitutes or production feature changes.
This validates receipt encoding/identity, malformed and impossible-state refusal,
legacy bytes and framing contracts.

**Other executed checks:** pinned `nightly-2026-08-31` formatting parsed the changed
Rust sources; independent reviews checked owner identity, approval binding, capacity,
append uncertainty, historical versus current state and snapshot refusal. The schema
validator passed with 210 schemas, 3,524 resolved references and zero errors.
Changed-path integrity manifests accompany the commits. The repository-wide manifest
audit still reports inherited proof-file mismatches and excluded/missing historical
entries outside this feature; no whole-repository integrity pass is claimed.

**Full runtime remains unverified:** two integrated checks were killed while compiling
unchanged `asupersync`; a later full IPC test build was cancelled during severe
shared-host memory/disk contention and repeated executor loss. The passing codec
harness does not validate the live server, daemon journal/supervisor, client
integration or physical device behavior. No dependency versions or qualification
gates were weakened.

On a responsive pinned-toolchain host, run these focused checks before making a
full native validation claim:

```sh
cargo +nightly-2026-08-31 test --locked -p fss-ipc --test ipc_wire_protocol --test control_outcome_contract
cargo +nightly-2026-08-31 test --locked -p fss-daemon --lib control::journal::tests
cargo +nightly-2026-08-31 test --locked -p fss-daemon --lib supervisor_tick::manifest_reload_tests
cargo +nightly-2026-08-31 test --locked -p fss-cli --lib query_cmd::ops_targets
```

## Qualification and development handoff — 2026-11-27

The implementation addresses concrete gaps in `fss-x4a.30.1.7` / INV-007 and
`fss-vit-je36t.6` / `fss-x4a.13`. It does not close those broad requirements.

Independent source reviews checked locking, API compatibility, exact retry binding,
inert recovery, uncertainty projection and response correlation. New regression functions
and updated existing fixtures cover those boundaries. Embedded MCP tool schemas were
parsed and their camera-supervision branches checked, and changed-path content hashes
were verified.

Pinned nightly formatting succeeded for the daemon/IPC/client reload files and the
storage/pack files in the exact retirement recovery increment. Native compilation and test execution remain unqualified: earlier attempts
exhausted disk in unchanged `pkcs8`; a current-head IPC attempt was killed in unchanged
`syn`. A second integrated check passed `fss-core` but was killed by SIGKILL compiling
unchanged `asupersync` before reaching the modified integration targets. A separate
codec-only harness compiled the exact production IPC control/error/handshake/protocol/
security/status/transport modules with the actual `fss-core` and ran the unchanged
`ipc_wire_protocol.rs`: all six tests passed, including reload tags, legacy bytes,
invalid keys, roundtrips and frame limits. It used no runtime/server mocks or production
feature changes. This does not qualify client/server integration, daemon reload or
retention recovery. A broader prior-path format check also found outstanding differences.
Source review and authored integration regressions are not passing release receipts.

On a healthy pinned-toolchain host, the focused continuation is:

```sh
cargo +nightly-2026-08-31 test --locked -p fss-ipc --test ipc_wire_protocol --test ipc_contract
cargo +nightly-2026-08-31 test --locked -p fss-pack --test retention_reference_contract
cargo +nightly-2026-08-31 test --locked -p fss-daemon --lib control::journal::tests
cargo +nightly-2026-08-31 test --locked -p fss-daemon --lib storage::retention::tests
cargo +nightly-2026-08-31 test --locked -p fss-cli --lib query_cmd::ops_targets
cargo +nightly-2026-08-31 test --locked -p fss-cli --bin fss-mcp
cargo +nightly-2026-08-31 test --locked -p fss-cli --test operational_mcp_targets_contract
```

Run the repository's pinned formatting and relevant qualification lanes before making a
release claim. Historical reload outcomes, exact encoded-source snapshot custody and
explicit snapshot unavailability are now implemented as described above. The
highest-impact remaining control work includes postconditions for the other control families and an explicit
operator resumption policy. Broader qualified retention/archive custody contracts remain
separate work.
