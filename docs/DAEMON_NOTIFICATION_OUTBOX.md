# Durable daemon notification review

The notification outbox retains references to committed incidents for operator review.
It is an inert backlog: an entry supplies no recipient, route, secret, capability,
prepared effect, or permission to send a notification. Provider acceptance, verified
delivery, and operator acknowledgement remain separate effect states.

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

## Live publication and recovery

Successful daemon perception publication observes each event with its exact canonical
commit receipt, including idempotent publication retries. An outbox write failure does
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

The process-local event-ID cursor advances only after selected observations are
durable. A completed sweep advances its watermark to the sequence captured at the
start of that sweep, so a newer revision of an already traversed event is found on the
next sweep. Restart begins a fresh inventory scan; durable observation commitments
deduplicate its results. Recovery discovers current heads, not every historical
notification opportunity whose incident has already become ineligible.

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
so a broken backlog never appears empty. A failed recovery page keeps its cursor and watermark for retry.
Capacity or an unverifiable head can block later recovery pages, and the refusal
remains visible; direct observations of new live commits still run independently.

Hard limits are 4,096 incident identities, 16,384 history records including bootstrap,
2 KiB per observation, and 256 entries per inspection. No candidate or deduplication
identity is evicted to make space. Capacity refusal leaves the candidate unrecorded
and requires visible backpressure from the caller. Storage I/O work is also bounded;
exhaustion can require a cold reopen before the record-count limit. Recovery additionally
bounds each head object to 1 MiB and page-head reads to 32 MiB; full lineage admission
uses its existing separate per-event metadata and ledger proof budgets. The supervisor
requests one head per step to limit this work on the capture path.

## Operator inspection

With the daemon stopped:

```sh
fss-daemon notification-outbox --root /path/to/deployment --site-id site:example --json
```

The command opens existing custody without creating a missing backlog or appending
records. Opening acquires the existing exclusive locks and synchronizes recovered
names. A live owner therefore prevents offline inspection. The response schema is
`fss.daemon_notification_outbox.v1`; it reports total and omitted entries, retained
review-required counts, first/latest references, and explicit absence of dispatch
authority. Review-required counts describe retained observations and are not a
fresh policy or delivery guarantee.

## Verification boundary

The follow-up startup-isolation change adds four real filesystem/synthetic-camera
regressions for corrupted bootstrap, either missing custodian, competing ownership and
an invalid initial path. These check continuing frame/GOP retention and the absence of
automatic reopening; the supervisor tests remain unexecuted. The original 11 outbox
component tests now pass on pinned nightly against the actual core, effect journal,
spool I/O and file-custody implementations in a smaller dependency build. This is
component validation, not daemon, live IPC or release qualification.

Twenty-seven focused tests are authored across the outbox, canonical discovery reader
and supervisor integration. They cover exact replay, immutable conflicts, withholding,
capacity, original commit roots, scope and custody failures, malformed data, crash-gap
recovery, changes behind an active cursor, corruption refusal/retry and continued
synthetic-camera capture after a runtime outbox failure. A local IPC regression
asserts that a failed outbox write cannot overtake ordered canonical announcements.
A further integration test runs real pixel-only camera frames through the executable
RGB model, admitted measured calibration, fusion, canonical publication, continuing
incident revisions and durable cold inspection. Its uncalibrated comparison must
retain an empty review backlog.

Changed Rust sources passed parsing and formatting checks with pinned
nightly-2026-08-31; locked dependency fetching and source/API review also completed.
The bounded `cargo test --locked --offline -p fss-daemon --lib notification` build
and the lighter `cargo check --locked --offline -p fss-daemon --tests` both stopped
when rustc was externally SIGKILLed while compiling the unchanged Asupersync 0.5.0
dependency. Neither reached daemon source diagnostics or executed these tests.
The kill cause was not established, and the resource watchdog did not fire. No
further heavyweight retry was started. Existing push CI remains queued/pending.
Native type checking, test execution and repository release qualification remain
unverified; authored regression coverage is not a passing receipt.

Automatic delivery, recipient/route admission, prepared-effect approval, provider
reconciliation and acknowledgement are not supplied by this backlog. Existing
notification effect APIs remain the authority for those operations; the broader
FSS-085/FSS-086 requirements remain open.
