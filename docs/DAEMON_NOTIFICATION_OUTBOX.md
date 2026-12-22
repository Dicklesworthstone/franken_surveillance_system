# Durable daemon notification review

The notification outbox retains references to committed incidents for operator review.
It is an inert backlog: an entry supplies no recipient, route, secret, capability,
prepared effect, or permission to send a notification. Provider acceptance, verified
delivery, and operator acknowledgement remain separate effect states.

For explicit delivery after stopping the recorder, `fss-daemon alert outbox-preview`
and `outbox-dispatch` review and execute a fixed page of up to sixteen incidents for
one approved route. They revalidate current native evidence and use the existing
delivery journal to skip previously attempted operations on restart. The outbox
itself supplies no dispatch grant. See [native event notifications](DAEMON_NATIVE_ALERTS.md#review-and-dispatch-a-fixed-outbox-page)
for commands, exact approval, pagination and partial-progress behavior.

## Retained contract

The first observation must be a corroborated event whose exact committed reference
policy requested `PrepareAlert`. A candidate is identified by deployment, deployment
root, contract basis, and stable event ID. New revisions update that same candidate.
Both the first qualifying observation and the latest observed revision remain visible.
Later withholding, rejection, resolution, and delivery-related event states are
recorded without inventing a new notification or proving an external delivery.

Every observation binds the event revision number, full event digest, decision
fingerprint, lifecycle state, reference-policy result, and the original event commit's
sequence, history root, and state root. These are reference commitments; the event
bytes remain in canonical storage. Before any delivery, a consumer must revalidate
the exact current event and policy and obtain approval for the exact route.

The outbox uses the existing file effect-journal envelope and trusted root-pin retainer.
Its versioned canonical record domain is `fss.daemon.notification_outbox.v1`;
candidate identities use `fss.daemon.notification_candidate.v1`. Canonical fields
are written explicitly, including the scope digest and record tag. Control JSON does
not define durable bytes.

### Standing admission record

For a new committed perception event with standing rules and a qualifying
outbox observation, the supervisor records the queue decision in the same
pinned append as the event. A later revision can change the decision.
The latest observation never inherits an earlier reason. The original
candidate ID, canonical event history and manual approval process stay intact.

Tag 1 retains its exact historical encoding. Tag 2 uses the same fields
through the state root, followed by the active site manifest digest, the
number of pending intents before evaluation (`u32`), and a state tag.

| State tag | Following fields |
| --- | --- |
| 0 | Rule count (`u32`, 1 through 32) and one result per rule in evaluation order |
| 1 | Snapshot unavailable, no rule results |
| 2 | Event missing from the snapshot, no rule results |
| 3 | Superseding revision (`u64`) strictly greater than the observed revision |

Each result binds the rule commitment, enabled and revoked Booleans, and a
one-byte disposition. The manifest commitment also covers the approval
digest. The journal stores no route, credential, rule name or media bytes.

| Tag | Disposition | Tag | Disposition |
| --- | --- | --- | --- |
| 0 | queued | 8 | kind_filtered |
| 1 | disabled | 9 | zone_filtered |
| 2 | revoked | 10 | duplicate_or_indeterminate |
| 3 | approval_mismatch | 11 | cooldown |
| 4 | invalid_evidence | 12 | rate_limited |
| 5 | needs_corroboration | 13 | circuit_open |
| 6 | terminal_or_rejected | 14 | queue_full |
| 7 | benign_excluded | 15 | unresolved_at_capacity |

An evaluated record adds 42 bytes plus 36 per rule, at most 1,194 bytes
within the original 2 KiB limit. The owner records no extra journal entry.
Replay rejects unknown tags, invalid counts and repeated commitments.
It also checks rule flags and the order of the admission checks. Invalid
retained evidence applies to every rule. A revoked or disabled rule cannot
reach the queue. Sticky revocation can still block a rule whose recorded
revocation flag is clear. A queue-full result requires a full queue at that
rule. Once a rule takes the last slot, later matching rules cannot reach
cooldown, rate or circuit checks. The unresolved-delivery
limit applies to the whole evaluation and precedes duplicate and queue checks.

The reader refuses contradictory records even if their journal pins verify.
Preserve the journal and pins for reconciliation. The record layout is
unchanged and there is no migration or rewrite on read.

Never backfill standing admission from current rules.
If the daemon stops between canonical publication and the review append,
recovery may restore the candidate alone. An exact historical scan leaves
an existing decision untouched. A conflicting live decision for the same
revision is refused. Older binaries reject tag 2 and quarantine review
custody. Upgrade all review readers before running a writer that can
produce tag 2. For rollback, keep a compatible reader and the journal
and its pins intact. Never discard history to make an old reader open it.

### Recovery of a withdrawn incident

An incident can become eligible and then be withdrawn before the outbox
observes it. For an unseen incident whose current head is ineligible,
the same verified lineage walk selects the earliest corroborated revision
with a committed `PrepareAlert` decision. If there is one, the daemon retains
that revision and the current head with their original commit receipts.
The incident appears in history with zero pending review work. Neither
observation asserts a standing evaluation. Intermediate revisions remain
gaps. An incident that never qualified stays out of the outbox.

The owner reserves two record slots before writing. Tag 3 uses the usual
domain and scope digest followed by two length-prefixed canonical tag 1
records for the same event, first the eligible observation and then its
ineligible successor. Revision and commit sequence must both increase.
The very next journal record must equal the second embedded record byte
for byte. The pair consumes two sequence numbers and contributes exactly
two observations. The owner publishes neither until both appends succeed.

If only the first record was durably pinned, stopped reads refuse the
incomplete pair. On restart the daemon owner can append only the exact
successor bound by that final prefix. A conflicting successor, broken pin,
or unpinned suffix still requires reconciliation. A failed append poisons
the running owner. Upgrade readers before deploying this writer. Readers
without tag 3 support refuse journals containing a pair. Existing tag 1
and tag 2 records, candidate IDs and history cursors keep their encodings.

## Live publication and recovery

Successful daemon perception publication observes each event with its exact canonical
commit receipt. An idempotent publication retry can return an older revision's receipt.
Before recording that retry, the daemon checks the current event ID, revision, digest,
state and commit sequence under the publication gate. A superseded retry cannot open
a review, consume a newer revision's live admission, enqueue a delivery or reset
ongoing scan progress. The regular sweep verifies any missing history. A missing
or conflicting head, or cancelled authority, refuses the retry observation.

This check adds one indexed head lookup per retry and no additional media or
history scan. A matching retry still deduplicates against the journal. An outbox write failure does
not retract that commit, misreport it as a publication failure, or stop source capture
after startup. Recovery status appears in tick reports and daemon telemetry: retained
and review-required counts, completed scan sequence, active-sweep status, and a stable
refusal identity. Outbox refusals do not inject synthetic canonical event-stream deltas.

Startup and each normal tick examine at most one current event head. Unknown or
changed heads must pass the existing complete event-lineage admission, including
retained revision bytes, predecessor history, original commit receipt, current
canonical object and sensor bindings. The exact reference decision path must request
`PrepareAlert`; a naked fingerprint cannot grant eligibility. Exact references
already retained in a healthy outbox skip repeat proof work without asserting fresh
custody or policy validity.

The process-local event-ID cursor advances only after selected valid observations are
durable. A damaged, missing or unverifiable incident head is reported as a refusal,
and traversal continues so unrelated incidents can still recover. No candidate is
invented for the refused head. A sweep containing any such refusal retains its previous
completed watermark and starts a fresh traversal on the next recovery step; healthy
already-retained observations deduplicate while the failed incident is retried.
The refusal remains visible until a complete clean sweep succeeds. Shared authority,
cancellation, anchor-drift and storage-owner failures still refuse the whole page.

A fully clean sweep advances its watermark to the sequence captured at the
start of that sweep, so a newer revision of an already traversed event is found on the
next sweep. Restart begins a fresh inventory scan; durable observation commitments
deduplicate its results. Currently eligible and previously observed incidents
keep the usual current-head recovery. The scan does not fill historical gaps
in an existing entry or reconstruct missed queue decisions. Selecting an
earlier eligible revision reuses the existing walk of up to 256 revisions
and its 64 MiB lineage read budget, with no second storage scan.

## Recovery and bounds

Exact historical retries append nothing and cannot regress the latest observation.
A changed payload for an existing revision, an unseen older revision, or a regressing
commit sequence is refused. The complete journal retains revision commitments so
that replay after restart deduplicates without discarding history.

The owner holds exclusive journal and pin-custody locks. Missing one side of custody,
an unpinned journal suffix, corrupt bytes, or a different deployment/root/contract
basis refuses opening. An ambiguous append poisons the live owner until explicit
cold recovery; it does not authorize retry or delivery. The trusted local pin files
are part of the existing local-storage trust boundary, not independent protection
against an adversary replacing the complete deployment.

The daemon attempts to open outbox custody before connecting camera drivers. Missing,
corrupt, mismatched, competing or unavailable custody quarantines notification review
while camera acquisition and recording continue. The original opening error is retained;
inspection and recovery refuse with that cause. No failed owner is silently replaced,
reopened or retried during that process, even if its files or locks are repaired.
An explicit cold restart can recover custody after repair. Telemetry distinguishes
`ready`, `poisoned` and `quarantined`; counts are `null` when custody is unavailable,
so a broken backlog never appears empty. A shared recovery failure keeps its cursor
and watermark for retry. Outbox capacity or ambiguous write failure can still block
further retention, while an unverifiable incident no longer blocks later event heads.
Direct observations of new live commits still run independently.

Hard limits are 4,096 incident identities, 16,384 history records including bootstrap,
2 KiB per observation, and 256 entries per inspection. No candidate or deduplication
identity is evicted to make space. Capacity refusal leaves the candidate unrecorded
and requires visible backpressure from the caller. Storage I/O work is also bounded;
exhaustion can require a cold reopen before the record-count limit. Recovery additionally
bounds each head object to 1 MiB and page-head reads to 32 MiB; full lineage admission
uses its existing separate per-event metadata and ledger proof budgets. The supervisor
requests one head per step to limit this work on the capture path.

## Operator inspection

With the daemon running:

```sh
fss-daemon notification-outbox --live --root /path/to/deployment --max-entries 100 --json
```

The explicit `--live` mode queries the existing owner-authenticated local IPC service
with `CAP-OBSERVE-STATUS-001`. It reads an immutable snapshot published by the owner,
without reopening journal custody or interrupting recording. The deployment ID is
discovered from the runtime descriptor; an optional `--site-id` must match. If
`ipc_socket_override` is configured, pass that IPC root to the live command. The
underlying outbox remains bound separately to the actual storage deployment root.

Default live JSON uses `fss.daemon_notification_outbox_page.v1`. Each page contains the exact
journal `head_sequence` and `head_root`, all-inventory counts, bounded first/latest
event references, recovery progress and any recovery refusal. `omitted_entries` counts
all rows outside this page, including previously returned rows. A non-null
`next_cursor` means more rows remain. Continue with that cursor and both parts of
the same head pin:

```sh
fss-daemon notification-outbox --live --root /path/to/deployment --max-entries 100 --json \
  --after-event-id="$NEXT_CURSOR" --head-sequence "$HEAD_SEQUENCE" --head-root "$HEAD_ROOT"
```

Copy those three values from the preceding response. Page sizes range from 1 to 256,
and event IDs are ordered consistently across the complete inventory. If a new
observation changes the journal head, continuation refuses with
`ERR-PRECONDITION-STALE-001`; restart with a fresh first page. An absent or foreign
cursor also refuses. This prevents mixing generations or silently losing entries
beyond the first 256. There is no offline fallback when live discovery, custody or
capability admission fails.

This reader accepts `--after-event-id=VALUE`, `--history-event-id=VALUE` and
`--site-id=VALUE`. Use that spelling for IDs beginning with a dash, including
`-h` and `--live`. The original separate arguments remain valid for ordinary IDs.

The supervisor publishes after startup, ordinary recovery and failed ticks that may
already have changed notification custody. A poisoned or quarantined owner yields a
refusal instead of its previous cached page. Each changed journal head shares a
bounded immutable index; each query copies at most one page and checks cancellation.
Old readers retain their original generation while later incident revisions arrive.
Recovery diagnostics may advance independently of the retained journal generation;
neither the snapshot nor its counters assert fresh event validity or delivery.

### Live admission counts

To investigate an alert after missing a live announcement, keep the recorder
running and request the latest decision for each retained incident.

```sh
fss-daemon notification-outbox --live --admissions --root /path/to/deployment --json
```

This selects `fss.daemon_notification_outbox_page.v2`. Keep `--admissions`
on each continuation. The same cursor and head rules apply. Each
`entries[].standing_admission` belongs to that row's latest revision.
For example, one rule may enqueue the incident while another hits cooldown.

```json
{"status":"attention_required","severity":"unknown","delivery":"unknown","counts":{"queued":1,"cooldown":1}}
```

Only nonzero counts appear. An attention hold takes priority over `queued`.
`held` means all rules declined without an attention hold. If the original
evaluation was unavailable, the status is `unknown`, `snapshot_unavailable`,
`event_unavailable` or `superseded`. Those states have no counts. The last
also names the newer revision. Superseded revisions skip rule evaluation
and do not increment suppression counts. The daemon never reconstructs a
decision from current rules. A restart with different rules can still
report a historical enqueue even when the current queue is empty.

The local status capability exposes aggregate counts only. Rule identities,
commitments, routes and the manifest digest stay off this page. To review
an outcome consult the separate effect journal before considering a retry.

The original request and response tags 10 and 13 retain their wire layout.
The opt-in request uses tag 13 and the same paging fields. Response tag 16
carries the v1 inventory followed by a matching row count and one summary
per entry in the same order. Each summary repeats the candidate ID, latest
revision and event digest. Its state tag is 0 for unknown, 1 for unavailable
snapshot, 2 for missing event, 3 for superseded with a newer revision, or
4 for sixteen one-byte counts indexed by the durable disposition tags.
An evaluation accounts for 1 through 32 rules. At most 23,300 additional
wire bytes are needed for 256 entries. Checked IPC encoding and decoding
reject counts that contradict the event state or a shared evidence or
capacity check. The observation count must fit both the revision span and
the commit sequence span. Reads use the same published snapshot
and add no journal writes. A mixed-version pair can still use the original
query. A request for counts must fail if the peer cannot supply them.
The previous daemon returned `ERR-IPC-WIRE-CORRUPT-001` on the new request.
Check the peer version and connection before interpreting this error. It
does not establish damage to the retained journal.

### Find live holds

Use this while the recorder owns the journal. The output limit applies to
matching incidents. A hold on the last source page can be the first result.

```sh
fss-daemon notification-outbox --root /path/to/deployment \
  --live --admissions --filter attention --max-entries 16 --json
```

| Filter | What qualifies at the latest retained revision |
| --- | --- |
| `attention` | An incident still requiring review with at least one attention hold, even if another rule queued it |
| `unknown` | An incident still requiring review without a recorded evaluation, including unavailable snapshots, missing events and superseded lookups |
| `gaps-and-holds` | Any missing revision from 1 through the latest revision, a withdrawn or otherwise ineligible latest observation, a missing evaluation, or any rule that did not queue |

The `fss.daemon_notification_admission_filter.v1` response keeps the v2
entry shape and uses `scope=latest_retained`. The counts
`attention_required_entries`, `unknown_entries`, `incidents_with_revision_gaps`
and `matched_entries` cover the entire retained inventory at the returned
head. Categories can overlap. `skipped` counts matches through the supplied
cursor. `omitted_entries` counts all inventory rows outside this output page,
including nonmatches. Continue only when `next_cursor` is present and non-null.
Repeat the filter and supply `--after-event-id="$CURSOR" --head-sequence "$SEQ"
--head-root "$ROOT"` from that response. A changed head or a cursor outside the
selection requires a fresh read without the cursor or pins.

Each invocation reads 1 to 16 status-authorized v2 pages of up to 256 entries
on one local connection (`source_pages`). The client checks up to 4,096
incidents, retains at most 256 results and prints only after the last page
passes validation. A refusal, an active scan or the lowest observed recovery
progress across pages remains visible. Conflicting recovery refusals during
the read require a fresh selection. Connection failures and unsupported
peers produce no partial results. Older clients can page through unfiltered
`--live --admissions` at the same head.

An empty selection cannot prove that an incident never occurred or that an
alert was delivered. A later revision can replace an earlier hold. For those
decisions, inspect [retained history](#find-holds-across-incidents) with
the recorder stopped. Severity and delivery remain unknown.

### Live dispatch warnings

Look for `standing_alerts_step` in the live dashboard activity log. One
step can cover several incidents. The most urgent outcome sets the status
for that step. All three carry `delivery=unknown`.

| Status | Meaning | Operator action |
|---|---|---|
| `reconcile_before_retry` | At least one attempt has an ambiguous outcome. | Check the durable effect journal and obtain independent evidence before considering another send. Automatic resend is blocked. |
| `review` | A check refused a send or an attempt failed before sending. | Inspect the reason counts and the retry disposition. |
| `adapter_accepted` | An endpoint replied with HTTP 2xx. | Seek separate evidence of recipient delivery if needed. |

Only subscribers with `CAP-OBSERVE-STATUS-001` receive the aggregate
counts. A missing vault configuration, failed vault unlock or unavailable
journal also raises `review`. Only status subscribers see the setup
reason, number of active rules or pending queue depth. Vault unlock
failure defers work. Running without a configured vault skips sends.

Each `failed_pre_send` contributes to one of `retries` (scheduled),
`retry_exhausted` (retry limit reached or backoff disabled),
`retry_queue_full` (no free slot among 64) or `retry_unconfirmed` (the
journal did not confirm failure). Only scheduled retries can run
automatically. An older deferred retry keeps its slot. A step that merely
defers work generates no new outcome. These summaries omit rule IDs,
targets and routes. The Rust report's legacy `delivered` counter means
endpoint acceptance.

The dashboard keeps the original admission details in the activity log
and matches fusion evidence to its event, revision and commit. Recent
dispatch warnings appear separately from the durable obligation count.
Another incident's acceptance cannot resolve an ambiguous attempt. The
window is bounded and resets on reconnect. Use retained history and the
effect journal for earlier observations.

The IPC envelope and stored formats are unchanged. Consumers of the old
`MaterialState` dispatch text should follow `Obligation` and
`EffectUncertainty` and read `adapter_accepted` in the status projection.
Both views use the same bus position and the public summary digest.

### Stopped-site inspection

With the daemon stopped:

```sh
fss-daemon notification-outbox --root /path/to/deployment --site-id site:example --json
```

This default mode opens existing custody without creating a missing backlog or appending
records. Opening acquires the existing exclusive locks and synchronizes recovered
names. A live owner therefore prevents offline inspection. The response schema is
`fss.daemon_notification_outbox.v1`; it reports total and omitted entries, retained
review-required counts, first/latest references, and explicit absence of dispatch
authority. Review-required counts describe retained observations and are not a
fresh policy or delivery guarantee.

Inspect `entries[].standing_admission` for the latest revision. When first
and latest differ, `first_standing_admission` describes the first revision.
The default stopped summary selects the most recent commits, while live pagination
uses event ID order. Compare the same head, candidate ID and latest event
digest across readers. Matching by position can pair different incidents.
An evaluated decision exposes the original manifest digest, starting queue
depth, queue limit and bounded rule outcomes. A mixed result can include
both a queue admission and a hold. `attention_required` takes priority in
that case. A queued intent can be lost before delivery. Reconcile the
effect journal before considering any retry. The review record itself
reports severity and delivery as `unknown`.

Daemon tick telemetry under `notification_outbox.standing_reviews` counts
latest review-eligible incidents with an attention hold and those without
an observed evaluation. The latter include legacy, scan-only, no-rule,
unavailable and superseded observations. Lost custody yields
`state=unavailable`. The live v1 outbox page retains its existing wire
layout. For per-rule history use stopped-daemon inspection. Authorized
subscribers can also see the live disposition on the original delta.

### Check for missing observations

In the supervisor's `fss.daemon_tick_summary.v1` JSONL,
`notification_outbox.incidents_with_revision_gaps` counts
retained incidents with at least one unobserved revision, including withheld
and terminal incidents. Each incident counts once, even if it has several
gaps or falls outside the displayed page. The count is `null` when custody is
quarantined or poisoned. It shares the existing pass over at most 4,096 entries.
Rust callers constructing `NotificationOutboxStatus` must supply this field.
Read it from `TickReport.notification_outbox` or the supervisor's bounded
`telemetry_jsonl()` history. The dashboard and IPC page schemas do not
expose an inventory-wide gap total.

Both live and stopped text summaries show `first_revision`, `observed_revisions`
and `unobserved_revisions`. In the existing JSON summaries, subtract
`observed_revisions` from `latest.event_revision` to get the same number.
For example, a first observation at revision 2 and a later one at revision 4
leave revisions 1 and 3 unobserved. Earlier revisions may never have qualified.
Zero gaps says nothing about newer commits outside the sweep, standing decisions,
delivery or incidents with no retained observations at all.

To locate the gaps after stopping the recorder, copy `head` from the text
summary (or `head_sequence` from JSON) and `head_root` into the history request.
Even the final text page shows both values. If the journal advances, obtain
a fresh summary and repeat the comparison at that pin.

```sh
fss-daemon notification-outbox --root "$ROOT" --site-id="$SITE" \
  --history-event-id="$EVENT_ID" --head-sequence "$HEAD" --head-root "$HEAD_ROOT" --json
```

### Find holds across incidents

If the stopped summary omits incidents or shows only a later resolution,
search the retained observations without supplying an event ID.

```sh
fss-daemon notification-outbox --root "$ROOT" --site-id="$SITE" \
  --history gaps-and-holds --max-entries 16 --json
```

The focused view skips a record only when all three conditions hold.

- Every configured rule queued the observation.
- The event was corroborated and its recorded policy decision was `PrepareAlert`.
- No revision numbers are missing since the previous observation of that event.

This keeps mixed results, including a queue admission alongside a cooldown
hold. It also keeps missing evaluations, duplicate or indeterminate decisions,
withdrawals and terminal revisions. A record can appear with `status=queued`
because earlier revisions are missing. A hold may have been resolved later.
Use `--history all` to include every retained observation in journal order.
An empty page cannot establish that delivery succeeded or no incident occurred.

In `fss.daemon_notification_site_history.v1`, `total_entries` counts distinct
incidents and `total_observations` counts all retained revisions.
`matched_observations` counts the selected records across every page.
`skipped` counts matches through the supplied cursor. Each row names the
original record, candidate, event and aggregate standing decision. The
row omits rule commitments, routes and manifest digests. Use its
`event.event_id` for the single-incident read below. Supply the same two
head fields on that first read to keep the investigation at one generation.

When `next_cursor` is an integer, repeat the same query with that record
number and the two head fields from the response.

```sh
fss-daemon notification-outbox --root "$ROOT" --site-id="$SITE" \
  --history gaps-and-holds --max-entries 16 --json \
  --after-record "$NEXT_CURSOR" --head-sequence "$HEAD_SEQUENCE" --head-root "$HEAD_ROOT"
```

Restart on a mode change. The cursor identifies a journal record, so a
cursor excluded by the selected mode or a changed head returns
`ERR-PRECONDITION-STALE-001`. A null cursor ends the traversal. Each call
checks the entire stopped journal, including records after the page and
records omitted by the filter. Up to 16,383 observations are checked, with
at most 32 rule results per observation and 256 rows returned. The query
uses the existing replay index and requires no new journal or migration.
Older readers can use the summary and single-event inspection only if they
understand every record tag present, including any recovery pair.

### One incident's retained history

The ordinary summary shows first and latest observations. A hold or
withdrawal between them may explain a missed alert. Stop the recorder,
then use the event ID from either review page to read the original
observations in journal order.

```sh
fss-daemon notification-outbox --root "$ROOT" --site-id="$SITE" \
  --history-event-id="$EVENT_ID" --max-entries 16 --json
```

If `next_cursor` is an integer, copy it and the two head fields from
the response. Keep the site and event unchanged.

```sh
fss-daemon notification-outbox --root "$ROOT" --site-id="$SITE" \
  --history-event-id="$EVENT_ID" --max-entries 16 --json \
  --after-record "$NEXT_CURSOR" --head-sequence "$HEAD_SEQUENCE" --head-root "$HEAD_ROOT"
```

The cursor is the one-based journal record number. Record 1 holds the
deployment scope. Using another event's record or a changed head returns
`ERR-PRECONDITION-STALE-001`. Restart that event from its first page.
If custody fails, preserve the journal and pins for reconciliation.
Removing a cursor cannot repair damaged history.

In `fss.daemon_notification_history.v1`, `total_observations` covers
the requested incident at the pinned head. `skipped` counts observations
through the previous cursor. A null `next_cursor` ends this traversal.
An event with no retained observation has `status=unknown` and no
candidate identity. Exhausting an existing event leaves `status=retained`.
Neither result proves whether an incident occurred.

Each observation binds its own event and standing decision.
`unobserved_revisions_before` counts revision numbers absent from this
journal since the prior observation of this event, including across pages.
For a first observation at revision 4 the count is 3. Those earlier
revisions may never have qualified for review. Missing decisions stay
unknown. No current rule is run against a past event. Terminal event states
do not resolve any outstanding delivery uncertainty.

This stopped-only query takes the same exclusive custody as the ordinary
summary. Each invocation validates the complete journal, up to 16,384
records including the header. It collects 1 to 256 observations per page
when available, each with at most 32 rule results. A malformed suffix
invalidates even the first page. There is no additional on-disk index,
record version, live response change or permission to send. Older readers
can still use the ordinary summary with the same journal version.

## Verification boundary

On 2026-12-17, the initial diagnostic builds with pinned nightly and cached
dependency libraries passed 521 daemon library tests, 33 binary tests and
9 supervisor integration tests. These exercised the live view and socket,
client response checks, CLI parser, custody failures, candidate recovery,
revision changes and a fresh CLI process reading the stopped site. The
library count includes the 142 targeted notification and control tests.

Two synthetic cameras produced distinct incidents under cooldown, rate
limiting and queue exhaustion. At capacity, eight incidents filled all
256 queue slots across 32 rules. The ninth retained all 32 queue holds.
A restart with revoked rules enqueued nothing. The previous reader accepted
the original history and refused new records. Damaging a new object
blocked inspection until its original bytes were restored.

Separate live checks compared both CLI generations against the restarted
owner on six synthetic sites. The default live pages were byte-identical.
The extended pages matched the stopped review counts across 17 incidents,
including mixed holds and enqueues. All 12 altered head pins were refused.
These checks used the local diagnostic builds identified in the handoff.

An independent fixture writer encoded seven observations including
cooldown, rate limiting, unavailable and superseded decisions between
two legacy records. The stopped CLI recovered the intermediate decisions
and the missing revision number across four pages. A malformed final
payload under intact journal pins blocked even a request for one row.
On a separate site, 257 observations with 32 queue holds each took two
pages. The first page used 1,376,548 JSON bytes and the CLI process peaked
at 16,528 KiB of resident memory on that host. Use a smaller page when
output size matters. Every page still requires complete custody checks.

Reproduce the live filter, restart and history regressions with the pinned workspace toolchain.

```sh
cargo test --locked --offline -p fss-daemon --lib notification_outbox::live_filter
cargo test --locked --offline -p fss-daemon --test daemon_supervisor_contract \
  cold_outbox_cli_recovers_a_distinct_incident_under_rate_and_queue_pressure
cargo test --locked --offline -p fss-daemon --test daemon_supervisor_contract \
  stopped_history_cli_preserves_an_intermediate_withdrawal_and_rejects_stale_pages
```

See the [session handoff](SESSION_HANDOFF_2026-12-17_INDEPENDENT_READER.json)
for the scoped source digests, test logs and limitations. The earlier
qualification attempts stopped at the repository manifest audit. The
reviewed inventory subsequently passed that audit. Clean release
qualification and real provider receipt remain unproven.

Automatic delivery, recipient/route admission, prepared-effect approval, provider
reconciliation and acknowledgement are not supplied by this backlog. Existing
notification effect APIs remain the authority for those operations; the broader
FSS-085/FSS-086 requirements remain open.
