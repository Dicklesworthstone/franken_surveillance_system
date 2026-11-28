# Exact source custody for snapshot controls

`snapshot_camera` retains a historical outcome for the exact latest buffered frame
selected by its original executor. A successful `snapshot_retained` receipt proves
that the selected encoded source was durably published and readable at the receipt's
canonical observation anchor. It does not request a new device exposure, render a
still image, establish present camera health, or create a future retention hold.

## Publication and readback

The supervisor keeps the selected frame's immutable `Arc`, drains outstanding camera
ring frames through the regular ingestion cursor, and finishes GOP publication. That
cursor prevents the snapshot path from handing the same frame to storage twice.

Readback selects the newest bounded import candidates for the exact sensor and
stream at the selected host receive time. It checks time overlap, completion,
adapter identity and stream generation, proves the original
canonical import batch against the current ledger head, and requires the original
object revision to remain current. The canonical proof and the materialized query
must identify the same anchor.

For a candidate source, a pack catalog fence prevents retirement or replacement
during verified readback. The daemon retention gate also excludes canonical
forwarding, retention and hold changes for the observation. Readback verifies:

- The live GOP root's identity, generation, kind, count, timestamp and digest links.
- The exact retained import metadata against the query-visible canonical payload,
  including byte accounting and pack object kinds.
- The whole retained FSMC source object's digest and container structure, codec,
  stream, clock basis, capture interval and frame count.
- Ordered, unambiguous frame sequences and timestamps, followed by the selected
  sequence's timestamp, flags, length, digest and actual encoded bytes.

Identical bytes at a different sequence, a previous generation, a merely staged
object, a retired root or an unrelated GOP cannot satisfy the request. A positive
receipt keeps the verified observation anchor; later unrelated commits cannot
replace it with a newer head.

## Bounded work and failure behavior

Source lookup inspects at most 64 indexed import candidates, newest first, with one
additional tuple peek to report truncation. Nonmatching candidates consume that
allowance too, so a long-lived stream does not require scanning all historical GOPs.
An exact source proven within the allowance establishes custody even when older
candidates remain. If none is proved and the lookup is truncated, it explicitly
refuses instead of claiming absence. Metadata objects are limited to 64 KiB and source
frames to the pack object's existing maximum. Verified pack reads share a 256 MiB
cumulative allowance. Historical proofs share the existing receipt budget: 16 epoch
inspections, 32,768 records and 128 MiB of read bytes across all candidates. Each
stage checks the supplied storage authority and cancellation region.

Missing camera, empty buffer and known retention blockage retain the existing
`snapshot_unavailable` outcome. Absence of a complete matching proof leaves progress
without a positive outcome. Corruption, conflicting identity, changed authority,
exhausted bounds, cancellation or uncertain storage publication cannot produce
success. Execution errors retain the existing indeterminate-operation behavior;
retry does not blindly redispatch them.

Only the original executing owner records the outcome. Exact keyed retries replay
the immutable receipt after further ingestion or restart without capturing,
flushing, extending retention or writing a replacement receipt. Later source
retirement does not rewrite what was observed earlier.

## Regression coverage

`storage::snapshot::tests` covers repeated bytes with distinct sequences, exact
frame selection, readback after reopen, pending versus published sources, identity
mismatches, metadata/source disk corruption, retirement, lookup exhaustion, recent
custody over long history, cancellation and foreign authority. Projection candidate
tests check exact scope, ordering, overlap, charging of nonmatching rows, truncation
and corrupt indexed rows. The supervisor retry regression checks refusal outcomes,
successful exact source fields, unchanged observation context and inert replay
after restart with an empty ring. The pack publication contract checks that live
root inspection is read-only, fences concurrent retirement, and never inspects
missing or retired roots.

Run these repository tests with the pinned toolchain:

```sh
cargo test --locked -p fss-daemon --lib storage::snapshot::tests
cargo test --locked -p fss-daemon --lib snapshot_retries_retain_exact_source_or_unavailability_without_redispatch
cargo test --locked -p fss-pack --test publication_integrity_contract live_root_readback
cargo test --locked -p fss-projection-store --lib recent_footage_tests
```

The implementation session could not run these runtime-dependent tests: both normal
and reduced-debug single-job builds were killed while compiling the unchanged
`asupersync` dependency, before daemon diagnostics. This authored coverage is not a
claim that those tests or the full qualification suite passed.

The four recent-candidate lookup tests did pass in a direct Rust component harness
using the exact production lookup/index methods, snapshot/schema structures, index
types and native test file against the real `fss-core` library. The harness omitted
unrelated projection table fields and error variants; it does not validate native
projection, storage, supervisor, catalog concurrency or control-journal integration.

## Retention pressure and identical reimports (2026-11-28 follow-up)

A live catalog publication must carry the same generation as the current canonical
import revision. Publishing identical metadata/media as a newer revision does not
upgrade the older catalog root's custody. A generation mismatch refuses verification
inside the catalog observation fence.

Retention pressure prevents new recording, but the executor can still verify the
already-retained selected frame through read-only source custody. That branch does
not advance ring consumers or flush another GOP. Normal unblocked execution keeps
drain, publication and bounded reverse lookup in that order. Known quota refusal
during flush returns the existing retention-blocked outcome; uncertain proof errors
remain errors. Exact keyed retries continue to replay the original observation.

Two additional regressions cover a byte-identical revision-2 reimport against a
generation-1 live root and keyed snapshot readback under pressure with unchanged
pack/catalog write counters, canonical head and all consumer cursors. They are
authored but unexecuted. The pinned native Cargo build was killed in unchanged
asupersync before this code could be checked. After the executor became unavailable,
these reviewed changes were recovered through GitHub with whitespace-only formatting
differences; final native formatting and integration gates remain outstanding.
