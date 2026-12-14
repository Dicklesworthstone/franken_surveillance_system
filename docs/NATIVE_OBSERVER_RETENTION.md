# Native observer metadata retention

Status: native storage publication implemented; supervisor admission is the next integration step.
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
Exhaustion is a refusal, never evidence that an outcome is absent. Observer catalog reads also
retain their existing complete-index bound: 4,096 reports before filtering by time or page.
Long-running deployments need a separately qualified bounded indexing/retention strategy;
this change does not claim unbounded readback.

## Validation and handoff

Nine native storage regression tests cover original receipts across restart, reordered and
duplicate inputs, subset refusal, quota refusal with a frozen basis, invalid admission, mixed
groups, ambiguous outcomes, corrupt metadata, wrong pack kinds and cold metadata-only readback.
The catalog fixture includes private answer, provider-log and transcript sentinels, none of
which may appear in retained public metadata.

Source and existing API contracts were independently reviewed. The provided executor was
unavailable, so Rust compilation, rustfmt, clippy and tests have not been executed in this
session. Native DSR qualification remains required; source review is not a test receipt.

Next required integration: replace the supervisor's discarded observer drains with bounded
immutable admission, conservative ordering/loss gaps and explicit startup/shutdown boundaries.
Keep source recording independent of observer publication failures. Preserve native camera
stream generation selection before adding a startup metadata commit.
