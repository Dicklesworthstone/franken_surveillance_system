# Continuing incidents in the live daemon

Native detector tracks can publish successive immutable revisions of one live
incident. The identity belongs to one pair of camera-local tracks, their source
and model generations, and the declared spatial relation. Different tracks,
streams, classes, directed corridors, or generations remain separate events.
This association does not establish a persistent global person identity.

## Current evidence and revision identity

The daemon supplies the corroborator with a digest of the sensor, stream and
generation, dimensions, zone, detector package, model generation and execution
profile. Each later observation preserves the event ID while advancing the
revision and linking `supersedes` to the exact previous revision digest. Previously
published revisions remain unchanged.

Only the latest retained observation of each tracked counterpart is considered.
A duplicate frame, a reexecuted receipt at the same capture time, or a regressing
capture time cannot manufacture another revision. Synthetic hints and callers
without verified track continuity use the existing individual-match behavior.

Each revision evaluates its current evidence afresh. It requires the same
independent support, calibration and policy thresholds as a first observation.
Repeated frames do not accumulate independent support or compound the previous
posterior. Weaker or shared-source support produces `Indeterminate` with `Hold`;
fresh independent evidence can later restore `Corroborated`. Clock uncertainty
continues to produce an explicit abstention. Missing observations establish
neither absence nor resolution.

## Bounds and resets

At most 64 incident segments are retained for continuation. They expire with the
observation watermark; capacity eviction removes the oldest segment. Each
segment contains at most the core lineage limit of 256 revisions. A continuing
pair then starts a fresh event ID with a non-supporting `DerivedFrom` link to the
previous segment's last revision. Its cumulative policy look counter continues,
so rollover does not reset the sequential look penalty.

Camera, stream, model, privacy and tracking discontinuities discard affected
continuations. A process restart begins a new tracking context whose first
actual observations seed its event IDs. The ledger retains earlier revisions
for query and audit; it does not reconstruct live tracker identity.

## Durable publication and retries

Before publication, storage verifies the complete retained event lineage against
exact canonical batches at one consistent published head. All selected revisions
share one canonical suffix scan, charged once to a cumulative limit of 4,096
epochs, 262,144 records and 256 MiB of history reads; event metadata reads share a
separate 64 MiB limit. A successor must have the next revision number, exact
predecessor, and an allowed nonterminal state transition. The check preserves
open sensor-tamper status across revisions.

Missing, conflicting or corrupt history refuses publication as a storage failure.
An exhausted event-history budget also refuses publication, but the supervisor
keeps recording, clears the affected analytic continuation state, and retains
explicit NotObservable analytic coverage with a budget-refusal witness. The
following observations start fresh incident identities instead of skipping an
unpublished predecessor. This bounded refusal grants no alert or absence claim.

Reoffering an identical canonical revision with the same sensor binding returns
its original commit receipt, including after restart or projection rebuild,
without appending a batch. A conflicting reuse of that event/revision is refused.
Each corroborated update pins its actual source GOPs; earlier revision sources
retain their existing holds.

Regression coverage is in `event_refresh_contract.rs`, the live corroboration
unit tests, daemon perception and storage event tests, and
`storage_retention_restart_contract.rs`. These cover continuity, uncertainty,
replay suppression, generation resets, bounded rollover, immutable publication,
corrupt history, and source retention. Hardware accuracy and live throughput are
separate qualification work.
