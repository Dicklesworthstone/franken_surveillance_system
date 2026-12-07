# Bounded streaming pack scrubbing

The background scrubber verifies sealed native packfiles over successive bounded
passes. It retains parser and hash state within a record or footer field, so even a
one-byte allowance can make forward progress through a larger object.

## Resource accounting

`ScrubBudget.max_bytes` bounds requested file bytes, including headers, payloads,
CRCs, footer inventory, whole-pack digest framing and failed reads. A sweep reads
each physical byte once. It does not buffer complete payloads or footers.

`max_objects` bounds attempted record/framing and footer-entry work units, including
continuations. It is not a count of successfully verified objects. `max_packs`
includes missing and unreadable packs. `last_pass_work()` returns charged bytes,
charged work units and examined packs even when a later error or cancellation
prevents a report.

The existing `verified_bytes` report field remains the framed size of objects whose
integrity checks completed in that pass. A large object can complete after several
passes, so this field can exceed the current pass's byte allowance. Use
`last_pass_work().charged_bytes` to inspect that allowance; do not treat successful
verification counts as I/O expenditure.

Exact footer/physical-record reconciliation retains at most 64 MiB of record
metadata per active pack. Reaching that ceiling returns a typed read-limit error;
it cannot produce a clean receipt.

## Integrity and resumability

The scanner checks record framing, CRC32C, payload SHA-256, exact footer membership,
canonical footer ordering, count, offsets, lengths, kinds and flags, and the final
whole-pack hash. A self-consistent rewritten whole-pack hash cannot legitimize
footer metadata that disagrees with physical records.

A resumable scan is bound to its original store and observed file identity. The
open file and pathname are rechecked after processing. The sweep retains its first
failure across yields and later clean packs. Inventory changes during the sweep
produce degraded coverage with a zero verified fraction; new inventory is examined
on the next sweep. Cancellation is checked throughout and after the final file and
inventory observations.

A clean verdict means the captured nonempty inventory finished without observed
defects or inventory drift. It is a historical integrity observation, not future
retention, independent replication, automatic repair or proof of availability from
another failure domain. The report's canonical v1 encoding and digest domain are
unchanged.

## Verification boundary

Regression sources cover tiny allowances across record/footer boundaries, large
records, failed-read charging, cancellation and resume, exact footer metadata,
truncation, persistent failures, changed inventory and replaced/unlinked files.
They compare valid inputs and corruption against the existing independent
full-pack verifier. Existing compacted-pack integration expectations account for
the newly charged footer work.

These new tests have not run in this session. The pinned compiler was killed in
unchanged `nix` before reaching the changed native code; the shared execution host
later reset and ran out of disk. Source/API review is complete, but native Cargo
and pinned formatting remain pending. Component verification should include:

```sh
cargo +nightly-2026-08-31 test --locked --offline -p fss-pack --lib scrubber::tests
cargo +nightly-2026-08-31 test --locked --offline -p fss-pack --test retention_compaction_contract --test pack_property_and_fault_contract
```

Repository-owned `scripts/qualify.sh` remains release authority. These implementation
changes do not close the broader WP-070 archive/repair/replication work.
