# Epoch writer ownership and ambiguous append recovery

`MerkleEpochLedger::open` acquires an exclusive OS lock on `ledger/LOCK` before
checkpoint inspection, epoch recovery, or tail truncation. Ownership lasts until the
ledger is dropped. A second cooperating writer receives `EpochLedgerError::WriterLocked`
and cannot rewrite the active writer's tail. Do not unlink or replace the lock file
while a writer is alive. Advisory ownership depends on all participants opening the same file.

## A writer stopped during publication

Keep the source, the attempted write and the last acknowledged anchor together.
Read-only inspection leaves the attempt in place. The next exclusive writer
can preserve the following files on open.

| Attempt | Admission | Retained path relative to the ledger | Diagnostic |
| --- | --- | --- | --- |
| `epochs/.<16 digits>.fssj.tmp` | An exact prefix of the 90-byte header for the next epoch, including zero or all 90 bytes | `quarantine/<original name>.interrupted` | `interrupted_epoch_header()` |
| `checkpoints/.seq-<20 digits>.fssc.tmp` | Canonically named, regular staged file and successful recovery of the associated ledger | `checkpoints/quarantine/<original name>.interrupted` | `interrupted_checkpoints()` |

The writer checks the expected sequence and previous history root against
recovered history. Only the exact initial header for this lineage can supply
a prefix before the first epoch. An existing checkpoint or checkpoint stage
with no epochs requires investigation. The writer refuses to invent a new
genesis in that case. A stage cannot commit an epoch or advance the head.

Treat competing header stages, unexpected header bytes, an occupied next
epoch and an unavailable quarantine as recovery failures. Keep the originals.
The writer rejects links in place of stages and checks for multiple hard
links on Unix. It syncs the file and the directories involved in moving it.
An occupied quarantine name gets a numeric suffix. Compare exact paths
from the open handle, since a later open only reports its own moves.
Corrupt **published** checkpoints retain separate diagnostics.

Native backup treats the two quarantine locations differently.
See [V2 recovery files](deployment_backup.md#v2-recovery-files) before planning.

## Pack ownership during handoff

The pack writer holds an exclusive lock on `LOCK` in the directory passed
to `PackStore::open`, beside the `objects` directory. An offline
replica reader holds a shared lock on the same file. Close all owners
before switching modes. A second writer or an overlapping writer and
reader receive `StoreLocked` immediately. A live second reader still
blocks a writer after the first reader closes.

The last field of each owner releases its lock explicitly after teardown.
This also applies when recovery fails after acquisition. A duplicate
descriptor inherited while starting a child cannot extend the owner's
lease. Do not unlink `LOCK` or retry a failed append to test availability.

## Append outcomes

A normal `CommitReceipt` names the canonical sequence, batch identity, anchor, and
history root after the record durability barriers.

`AppendIndeterminate` means a body write, body sync, commit-trailer write, or commit sync
failed after append began. The writer retains the exact attempted bytes and validated
successor. New preparation, appends, checkpoints, and full-chain verification are fenced
until that attempt is reconciled. Reads of the last published head remain available;
they do not establish the uncertain append's outcome.

`reconcile_pending` verifies the previously committed boundary and compares the observed
tail against the exact attempted record. A complete matching record is synced and adopted
with its original receipt. A proven incomplete prefix is preserved in quarantine before
truncation when `IncompleteTailPolicy::Truncate` is explicitly selected. Reject mode
preserves an incomplete tail and retains the fence. Changed bytes or unexpected lengths
are never truncated as a guessed repair. Every failed reconciliation retains the pending
identity so that reconciliation can be retried without redispatching the evidence.

Successful reconciliation returns `Committed(receipt)` or `NotCommitted { sequence }`.
The storage adapter maps these to its existing recovery outcome and caches a committed
identity before permitting subsequent duplicate observation.

## Checkpoint failure after a durable commit

`CommittedCheckpointFailed` is a distinct outcome: the canonical batch is already durable,
and its exact receipt is carried in the error. Optional periodic checkpoint maintenance
failed after that publication. Do not infer rollback or submit the same evidence as a
new operation.

`MerkleEpochStorage::force_checkpoint` provides cancellation- and authority-checked repair
on the same adapter handle. Its retained duplicate identity remains intact. An unresolved
append still fences this repair. The lower-level ledger exposes its existing
`force_checkpoint` for callers that own its authority boundary.

The direct pack/ledger/projection combiner uses the durable receipt to apply the batch
when a periodic ledger checkpoint fails. After successful projection, each submitter and
the daemon storage caller receive the commit identity and a separate checkpoint diagnostic.
If projection also fails, `CommittedProjectionFailed` carries the original ledger receipt,
the projection error, and any ledger checkpoint diagnostic. Recover the projection against
that receipt before submitting further evidence.

## Projection preparation and snapshot maintenance

Keep one `MvccProjectionStore` per projection directory. Each store holds
`mvcc.snap.lock` until its WAL closes. Share the store between callers
and retain immutable snapshots for readers. An overlapping open returns
`ProjectionError::Io` with `WouldBlock`. At the orient bridge it becomes
`DeploymentReadError::Unreadable`. End the writer's ownership before
opening a successor. A reader holding only a snapshot can stay open.

Both bridge entrypoints select authority from the bounded canonical
`LAYOUT`. A V1 deployment reads its journal even when a stray
`ledger/epochs` exists. V2 recovery needs a published epoch, including
the genesis header for a deployment with no commits. An empty directory
or a V1 journal cannot supply it. A migration or restore marker blocks
projection recovery. Check the root and the ledger, object and projection
directories before retrying. Keep them under the same owner, without
symlink aliases.

The bridge performs writer recovery. Close the native epoch writer and
the pack owner first. The bridge keeps these owners through deletion
verification and payload replay, then releases them. Ordinary interrupted
epoch or pack maintenance may run on open. The bridge cannot initialize
missing epoch history. Use the read-only metadata APIs for observation.

* Use `open_empty` only for a fresh directory. It refuses an existing
  `mvcc.snap`, `mvcc.wal` or `.mvcc.snap.tmp`, including a zero-length file.
* Use `open_or_rebuild` with the canonical source and payload resolver for
  an existing deployment. The writer must reconcile against the canonical
  head before moving any interrupted snapshot.
* Use `ProjectionBridge::rebuild_from_canonical` for explicit full replay.
  Its recovery report gives `ProjectionRebuildReason::Requested`. A failed
  replay leaves the previous snapshot, WAL and stage in place. Following
  successful replay, the writer moves the prior snapshot and WAL into
  `quarantine` with a `.superseded-0001` suffix and publishes the replacement.
  Rebuild starts without a scrub receipt. Run the scrub separately.

For cancellable work, pass the caller's stop probe to
`open_or_catch_up_cancellable` or `rebuild_from_canonical_cancellable`.
Cancellation during validation leaves the prior projection files in place.
The directory and its lease file may have been created. At the store the
error is `ProjectionError::Cancelled`. Retained readers classify cancellation
from the request's own stop authority. A stopped migration keeps its
incomplete marker. After the last check before moving files, the writer
drains publication and returns its actual result. A stop request is never
evidence of rollback.

Inspect `recovery_report().quarantined_files` on this open. Interrupted
stages have an `.interrupted-0001` suffix even if their bytes could decode.
Occupied names advance the suffix up to 10,000 attempts. Keep these files
and any error when storage or publication fails. Moves and replacement
are separate durability steps. After interruption, replay canonical history
again. A retained stage cannot establish coverage or authority.

The direct pack/ledger/projection sink resolves and validates required projection
payloads, computes the successor snapshot, and encodes its bounded WAL frame before
appending the canonical batch. Preparation retains projection writer ownership until
publication. A missing or malformed projected payload is therefore a precommit refusal;
it does not create a canonical row that cannot be replayed. A projection that is already
behind the canonical sequence, authority root, or history root fences another wave before
pack persistence until the existing committed history is recovered.

After the WAL and new projection head are published, optional snapshot creation or WAL
reset can still fail. The sink returns the successful commit receipt with
`projection_snapshot_failure`; any concurrent ledger checkpoint failure remains available
separately in `checkpoint_failure`. Both diagnostics reach coalesced and daemon storage
receipts. Repair the affected maintenance target and call `compact_snapshot` or the
ledger checkpoint repair API as appropriate; do not resubmit the committed mutation.

Direct projection `apply_delta_batch` and `record_scrub_receipt` callers receive
`ProjectionError::AppliedMaintenanceFailed` with the already-visible anchor when this
postpublication maintenance fails. A projection WAL or visibility failure after canonical
commitment still returns `CommittedProjectionFailed` with the exact canonical receipt;
recover that projection before admitting another wave.

## Verification boundary

The writer recovery suite covers exclusion, reconciliation, altered candidates,
rollover, checkpoint failure after commit and all 91 prefix lengths at both
initialization and rotation. Run it with the repository's pinned toolchain.
The prefix sweep tests known disk states. Process termination and power loss
require their own evidence.

```sh
cargo test --locked --offline -p fss-ledger --test merkle_writer_recovery_contract
```
