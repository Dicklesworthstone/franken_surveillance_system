# Durable storage-integrity repair obligations

A latest doctor receipt can be replaced by a later observation or lost when a
derived projection is rebuilt. Storage corruption therefore needs explicit
canonical repair debt in addition to that summary.

## Maintenance behavior

Each maintenance tick runs its one bounded pack-scrub pass before retention and
compaction. Missing pack files and damaged footers can prevent those later
operations from reading their inputs; they no longer prevent the earlier
diagnosis from reaching the ordered ledger.

A report requiring repair creates Pending `FAMILY_OBLIGATION` records in the
existing effect-plane obligation vocabulary. The terminal predicate requires
explicit proof of verified repair or an explicit irrecoverable custody
disposition. The diagnosis is not a terminal repair proof, and no repair effect is
performed or authorized by this publication.

Each finding has a deterministic identity derived from the site, immutable pack
identifier, byte offset, failure tag and optional object digest. Observation time,
sweep number, report digest and diagnostic wording are excluded from that identity.
Repeated observations therefore reuse the existing obligation. A stored witness
retains the exact finding, time, sweep and report digest without trying to read the
damaged or missing source again.

Obligations already present in the canonical projection are left in their current
lifecycle state, including an explicit terminal resolution. An operation/predicate
identity conflict refuses, as does a known canonical object with no matching
projection record. A later clean scan never silently resolves previous debt.

## Bounded publication and failures

New findings are published in groups of at most 128, with two metadata objects per
finding and one obligation delta. The group size also respects the combiner's
default delta/object ceilings. Each group uses the existing authorized commit
combiner, and generation bookkeeping advances only after that group's commit.

A later group may fail after earlier groups committed. The error propagates;
already committed debt remains available and retries deduplicate it. Cancellation
is checked at group boundaries and by the combiner. No new reader, worker,
asynchronous runtime or repair authority is introduced.

IPC exposes a detected Failed status before obligation publication is attempted,
so publication failure cannot leave an old Completed status visible. A frozen
scrub cohort that finishes after new packs appear remains Running until the
current inventory receives a Clean verdict.

The doctor receipt is anchored before diagnosis and retention commits. It records
that historical integrity observation, not a second post-compaction audit. This
ordering does not double the per-tick scrub allowance.

## Explicit limits

Original retention and compaction errors still propagate. A missing pack may
therefore leave a failed maintenance tick after its repair obligation has been
durably recorded. This change does not implement automatic byte repair,
replication, source quarantine, hardware validation or new retention pins for
arbitrary obligations.

Canonical repair debt survives normal restart and projection rebuild. Full
recovery still requires readable canonical history; recording a diagnosis cannot
repair an already unreadable ledger or replace unavailable storage hardware.

## Regression coverage and execution status

Five new storage contracts cover stable identity, durable debt and deduplication,
clean scans preserving debt, projection rebuild/restart, missing-pack diagnosis,
publication failure preserving Failed IPC, and heavy corruption exceeding one
combiner proposal. A separate live-sealing regression exercises the actual
scrubber-to-IPC status boundary.

Source/API review and exact integrity hashes completed. Pinned native builds were
SIGKILLed in unchanged fss-core/asupersync and the execution host then became
unavailable. The new tests and pinned formatting remain unexecuted:

```sh
cargo +nightly-2026-08-31 test --locked --offline -p fss-daemon --lib storage::integrity::tests
cargo +nightly-2026-08-31 test --locked --offline -p fss-daemon --lib storage_types::scrub_tests
```

Repository-owned `scripts/qualify.sh` remains the broader qualification authority.
