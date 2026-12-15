# Native observer metadata retention

Status: native storage publication and bounded supervisor admission implemented; native execution
and the full RC-T19 cross-process qualification remain outstanding.
Scope: RC-26 / `fss-rc-bridge-epic-tzu2o.32` and RC-T19 / `fss-rc-bridge-epic-tzu2o.33`.
These beads remain open. This change is not a production qualification or a live-provider result.

## Native publication contract

`StorageEngine::publish_observer_events_with_authority` accepts a complete immutable group of
`RetainedObserverEvent` records. It validates the site, canonical encoding and original native
evidence basis before any append. The existing pack, ledger and projection combiner publishes
the group in that order, with the canonical root last.

Admission permits at most 256 input records and 1 MiB of canonical metadata per call. Exact
duplicate records share one content-addressed identity. Each observer delta has generation one
and belongs to the cognition plane. The publication boundary does not grant effect authority.

An exact retry verifies canonical inclusion, current object revision, the complete original
observer group and the original metadata bytes and pack kind. It returns the original receipt,
including after reopening the native layout. A subset, mixed committed/new group, or group drawn
from different commits refuses without appending the remaining records. Unrelated families
may share the original coalesced commit.

An ambiguous submit outcome retains the exact request identity in process. Another group
cannot pass it, and an unproved absence never permits automatic resend. The exact request can
settle only with its original canonical receipt, or storage can reopen through the existing
native recovery policy. Quota refusal before submit leaves no pending latch and permits a later
retry with its original evidence basis. Independent coverage publication remains available.

## What is retained

The existing retained codec stores bounded scalar provenance, receipt identity, uncertainty,
capture timing, lifecycle outcomes and explicit gaps. Answer bodies, provider log identifiers,
transcript references and media are omitted. Metadata publication does not open or retain the
referenced source media or redaction proofs. Catalog results therefore continue to state that
source custody, current privacy and redaction proof validity have not been revalidated.

Historical prefix proofs and cold reconciliation use the existing bounded ledger proof budget.
Exhaustion is a refusal, never evidence that an outcome is absent. Default observer catalog reads
retain their complete-index bound of 4,096 reports before filtering. The explicit
`--observer-history windowed` traversal verifies complete bounded observer history and lifecycle
invalidators while materializing one page, so larger histories can fit the same row allowance.
Total authority-history and aggregate I/O limits remain unchanged; each page still scans history.
See [windowed observer discovery](AGENT_REPORT_CATALOG.md#windowed-observer-history).

## Supervisor lifecycle and loss handling

The supervisor now admits each bounded manager drain instead of discarding it. It validates the
outer sensor/session/epoch/mask and billing tuple before converting a witnessed accepted beat
to scalar metadata. Missing or inconsistent receipts become fixed-code scoped gaps.
Adjudication results without a witnessed recommendation remain explicit refusals, including
results whose provider-side boolean says accepted.

Pending admission is bounded by eight groups and 4 MiB of encoded metadata, with two group
slots and 8 KiB reserved for process boundaries. An ordinary drain has at most 32 outcomes plus
two site gap records and at most 1 MiB encoded bytes. Duplicate generated gap reasons are
coalesced with their known omission counts before content identities are computed.

The first failed group stays frozen. Admission detects records that overlap another pending
group so equal tick times cannot form a later mixed committed/new request. The complete new
group is omitted with explicit loss accounting. No failed group is partially published, no
observation time is invented, and no retry silently selects a newer evidence basis.

Priority resets and provider switches can overtake ordinary beats. An ordering-uncertainty
gap invalidates every affected atomic group through the first short drain, including a tail
spanning several full drains. Queue drops and malformed outcomes retain known counts; an
unknown extent remains zero under the retained codec's explicit unknown-extent contract.

A site-wide process-start gap is attempted even with observers disabled. It is added after
camera stream generations and opening source boundaries have been selected, preserving their
existing identities. Shutdown drains a bounded amount of observer work, joins the manager and
attempts a final site-wide unknown-tail gap while storage authority is still live. A colliding
known-loss detail cannot prevent the standalone terminal invalidation from being admitted;
the exact count stays visibly unreported when it cannot yet be retained.

Camera recording continues through observer publication refusals. Tick and shutdown reports,
the public status accessor and fixed-code JSONL diagnostics expose pending records/bytes,
published records, known losses and failed attempts. These process-local counters are not
authenticated by the existing shutdown v1 digest and are not a durable spool. A crash can lose
pending work; a later startup records unknown continuity instead of claiming a complete tail.

## Validation and handoff

Nine native storage regression tests cover original receipts across restart, reordered and
duplicate inputs, subset refusal, quota refusal with a frozen basis, invalid admission, mixed
groups, ambiguous outcomes, corrupt metadata, wrong pack kinds and cold metadata-only readback.
The catalog fixture includes private answer, provider-log and transcript sentinels, none of
which may appear in retained public metadata.

Source and existing API contracts were independently reviewed. The provided executor was
unavailable, so Rust compilation, rustfmt, clippy and tests have not been executed in this
session. Native DSR qualification remains required; source review is not a test receipt.

Eleven admission tests cover immutable retry bytes, bounded saturation, repeated identities,
terminal-boundary reserves, cross-drain ordering, missing receipts, mismatched outer sensors,
unwitnessed adjudication and invalid process identities. Three native supervisor integration
tests cover disabled-observer source recording, zero-tick shutdown and startup invalidation
of an older retained beat even when a query hides the startup gap. The accepted beat in that
integration fixture is seeded through native storage; it is not a live-provider observation.

The existing camera-readiness contract now checks that paired source-offline evidence precedes
the terminal observer boundary and that the final projection anchor equals the shutdown head.

Remaining obligations are live masked-frame admission qualification (RC-25/RC-T18), the named
RC-T19 bounded runner and full CLI/MCP query/follow matrix, late-output/privacy/deletion cases,
witnessed adjudication, transcript disposition and independent DSR execution. A persistent
anchor-bound index remains necessary for reads whose I/O scales only with the page. The windowed
reader removes the full-row materialization ceiling while retaining bounded complete-history
verification. No bead is closed by source-only work.
