# Daemon recording retention across restarts

The daemon reconstructs its retained recording set from committed pack catalog
roots when opening a deployment. A restart preserves logical occupancy, stable
root identifiers, durable operator holds and the exact recording roots selected
for corroborated events. It does not start a new empty accounting ring.

## Source handoff and interrupted publication

The ingest cursor advances only after storage accepts ownership of each frame.
A tentative ring read cannot acknowledge the unaccepted remainder of a batch when
an earlier flush fails. Accepted source stays in the GOP buffer through a known
precommit failure; retrying the flush reuses those shared source allocations.

Before a due reconnect can replace its ring generation, the supervisor performs
the same bounded handoff of the old ring. A storage failure preserves the
unaccepted remainder and prevents generation replacement. Pinned capacity defers
that camera's reconnect while the daemon continues ordinary maintenance; it does
not clear the ring to make the new session appear ready.

The storage handoff also meters its per-camera GOP buffer against
`ring_max_bytes`, using the acquisition ring's accounting for encoded and
decoded frame bytes. This is a ceiling for each buffer, not a process-wide
memory limit. Before accepting a frame that would cross that ceiling or the
pack object size limit (including the FSMC header and frame table), storage
publishes the current GOP. A frame that cannot fit by itself is refused before
handoff. A codec, adapter, stream ID, or generation change starts a new GOP so
its header continues to describe all frames it contains.

After the canonical commit is acknowledged, storage keeps a pending publication
receipt until the matching catalog root and retention candidate are established.
Retrying that phase does not append another canonical import. An opaque sink
failure has an indeterminate commit outcome: new source submission stops until
storage reopens and replays the ledger. An uncertain catalog append similarly
requires reopen instead of a blind journal retry.

Startup completes a missing daemon GOP root only after verifying its canonical
metadata, bounded source bytes and frame digests, stream identity, frame count,
capture interval, and exact active import batch. The active import's ledger batch
must contain the same object identity, payload digest, generation, family, and
plane. Sharing source bytes with a later import cannot revive an older missing
root. Existing retired or superseded catalog identities keep their lifecycle,
and canonically retired or physically tombstoned footage is never reconstructed
as live evidence.

The canonical import does not identify the original catalog version. A missing
descriptor therefore cannot prove the absence of legacy in-memory holds.
Reconstructed roots retain the existing
`recovery:legacy-hold-state-unverified` blocker; ordinary successful publications
continue to use `media-gop-v2`.

Graceful supervisor shutdown drains the remaining bounded ingest ring before
cancelling storage authority, then flushes each GOP. Drain, publication, or cleanup
failures are reported while source sessions, IPC, and owned regions still receive
cleanup attempts. Storage refuses a clean shutdown receipt while buffered source,
pending publications, or indeterminate commits remain.

These guarantees cover running-process ownership and canonical commits whose
catalog publication was interrupted. Frames that never reached a canonical
commit are not made durable against process termination by this mechanism.

## Interrupted pack writes

On restart the pack writer verifies each complete record while rebuilding the
active pack. A CRC, SHA-256, framing, size-limit, or read error stops recovery
before the writer changes that pack. Later recordings remain in place. The same
rule applies when a damaged sealed footer forces the store to inspect the
records. A matching saved active-index inventory forbids trimming anywhere
inside its recorded length.

For an unindexed append tail, the writer trims an incomplete record header with
the expected magic and version prefix. It trims a partial seal only if every
available footer byte matches the footer generated from the verified records.
When the complete payload survived and only the final one to four checksum bytes
are missing, it validates the payload digest and existing checksum bytes before
writing and syncing the missing suffix. Reopening can retry after another
interruption. Repairing the object does not publish a recording root.

A full header declaring a body beyond the available bytes can represent either
an interrupted write or a damaged length covering later objects. The store
refuses to open that pack and preserves the original bytes for repair. The
writer cannot infer a safe truncation offset from that length.

## Per-camera retention

Each camera in the daemon's `fss.site_manifest.v1` may set `retain_hot_ns`
and `max_sensor_bytes` independently. Omitted fields inherit the site's
`retain_hot_ns` and `ring_cap_bytes`, respectively. The duration is a
nonnegative integer in nanoseconds. Zero makes unheld media eligible at its
capture end. The byte quota must be positive and covers retained media for
that sensor. `ring_max_bytes` controls the separate in-memory acquisition buffer.

On a maintenance tick the daemon applies age expiry, then per-sensor quotas,
then deployment-wide pressure. A per-camera quota cannot reserve space against
site-wide pressure. An active hold keeps its recording through quota and age
expiry. Retention changes take effect on a drained restart, including for
recordings recovered from earlier runs.

At startup and after each retention pass, the daemon sums protected source bytes
for each camera. When these bytes reach the camera's effective `max_sensor_bytes`,
new frames for that camera receive `ERR-STORAGE-QUOTA-PINNED-001`. Other cameras
continue recording while the deployment has space. Live preview continues for the
affected camera, and its source ring remains bounded. The daemon withholds new
perception inputs and resets that camera’s stale evidence before the next tick.
When a hold or competing catalog reference is released, the next maintenance
assessment admits new frames again. Each camera’s JSONL line includes
`retention_pinned_bytes`, `retention_cap_bytes`, and `retention_quota_pinned`.

## Recorded media and durable pins

New daemon GOP roots use the semantic kind `media-gop-v2`. Their FSMC source
chunks and FSPP footage-import metadata retain the existing byte formats.
Startup walks the complete catalog in bounded pages, verifies each live GOP's
metadata digest and its agreement with the source identity, size, frame count,
capture interval and indexed object kind, and restores the source candidate.
Corrupt or missing live metadata refuses opening instead of silently dropping
the recording from retention.

Operator holds are canonical `evidence_hold` deltas, committed with their
metadata through the ordinary pack/ledger/projection owner. The existing
`StorageEngine::pin_candidate_hold` method now reports success only after that
durable commit. Integrators needing typed failures and explicit authority can
use:

```rust,ignore
storage.set_candidate_hold(root_id, hold_id, true, authority_cx, region_tree)?;
storage.set_candidate_hold(root_id, hold_id, false, authority_cx, region_tree)?;
```

Hold identity cannot silently move to a different root. Active canonical holds
on a GOP's source or metadata digest protect that GOP. Canonical releases are
reflected before the next retention decision. Explicit caller-registered
candidates keep their caller-owned reconstruction contract.

When an event reaches corroboration, the engine commits its selected per-sensor
media pins in the same proposal as the event revision. Reopening therefore
keeps the original source roots pinned instead of selecting a newer recording.
The existing conservative event-pin lifetime is preserved; this change does
not introduce automatic event-hold expiry.

Live catalog roots outside the retention inventory also protect recordings they
reference as source or metadata. A paged reference check runs before an eviction
pass; its blockers participate in quota accounting as well as deletion selection.

The maintenance decision, canonical retirement and physical deletion share an
ownership gate with forwarded canonical writes. A forwarded hold cannot be
inserted between the hold snapshot and deletion. Hold/deletion control remains
available under pinned-capacity pressure, so retention controls can clear the
condition that paused recording.

New event commits retain the complete, validated event revision in the metadata pack.
The projected event root and the ledger witness identify the same domain-separated
revision bytes, including supporting and contradicting evidence, failure domains, model
receipt references, uncertainty, and the decision path. Those bytes can be read by
digest after a projection rebuild. Older summary-only commits may lack the revision
object. A reference inside a retained revision does not establish custody of the
referenced model receipt or footage.

## Retirement and replay

Media expiration first commits canonical footage-deletion deltas, then commits
catalog and object tombstones, and finally compacts eligible sealed packs.
Footage queries therefore stop advertising the retired recordings before their
source objects become unreadable.

Original footage-import metadata, event pins and deletion payloads remain
available for ledger replay from genesis. They are not included in the GOP's
reclaimable source set. Deleting the derived MVCC snapshot consequently does
not depend on the expired video remaining on disk.

Logical capacity accounting includes protected canonical payloads and other
objects outside recoverable media closures. Retiring video cannot make those
bytes disappear from the capacity calculation. Physical pack bytes and actual
compaction reclamation remain separate measurements. If protected data consumes
critical capacity, ingest pauses with the existing
`ERR-STORAGE-QUOTA-PINNED-001` state.

## Interrupted deletion

A canonical retirement may reach disk before any physical tombstone. Its
still-live root remains accounted after restart; the next eligible retention
pass can finish physical cleanup without another semantic retirement.

If the catalog tombstone reached disk before the object tombstone, the engine
tracks that pending root separately. Completion requires the exact catalog
identity, an absent canonical footage row, no current source/metadata hold, and
no retained source reference. The pack owner also checks all live catalog root
and metadata references before committing the original deletion reason. A
newer hold defers completion and keeps the bytes in protected accounting.

Already durable object tombstones are idempotent and repair an interrupted
live-index removal. Sealed-pack reclamation resumes even on a maintenance tick
that selects no new eviction. These recovery operations run while the daemon's
owned writers are quiescent; they do not grant independent deletion authority.

## Existing deployments

Older `media-gop-v1` roots predate durable daemon pins. Their historical
in-memory holds cannot be recovered or proven absent. The engine restores their
occupancy and attaches the explicit
`recovery:legacy-hold-state-unverified` blocker. This records uncertainty; it
does not assert that a legal hold historically existed.

Legacy recordings remain protected from automatic expiration. New v2 recordings
use normal durable hold/release and retention behavior across subsequent
restarts. Explicit historical deletion still requires the deployment's existing
deletion authority. This change cannot recover payloads already removed by an
older daemon, and does not migrate such recordings into an assertion of no hold.

## Focused contracts

The daemon contracts also exercise cancelled flush retries, postcommit catalog
conflicts, exact-once missing-root recovery, retired/superseded and duplicate-content
non-resurrection, partial ring handoff, and shutdown draining beyond the per-tick
ingest budget.

The daemon restart contracts exercise restored occupancy and root identities,
durable hold/release behavior, canonical query retirement and rebuild without
the derived projection, event-source pins, and conservative legacy handling.
Pack recovery contracts exercise the catalog-only and object-log-before-
compaction interruption boundaries, original reason preservation, metadata
survival, idempotence, and protected references beyond the first catalog page.

```sh
cargo test --locked -p fss-daemon --test storage_retention_restart_contract
cargo test --locked -p fss-pack --test retention_compaction_contract catalog_retirement_recovery_
```
