# Native media retention preserves decoder predecessors

The recorder's fixed frame/byte chunk boundary is not necessarily an AVC or HEVC
decoder reset. A retained event can begin in a later chunk whose P/B pictures still
need an earlier IDR, parameter sets and reference pictures. Protecting only the
event's overlapping chunk can leave source bytes present but undecodable.

## Event evidence keeps its source chain

Event source selection now expands backward through verified predecessor chunks
until it reaches a configured IDR boundary. The ordinary durable event holds cover
that entire closure, including chunks before the event interval. Reopening storage
restores those holds through the existing canonical projection. Releasing the event
holds uses the existing reviewed hold-release operation; the change creates no new
storage format or independent hold lifecycle.

Each link verifies retained metadata, source digest, frame integrity and sequence,
exact sensor/stream/generation/codec/adapter identity, and continuity. A shortened or
sanitized catalog prefix is only an index hint. An unrelated stream's keyframe cannot
certify that another stream's dependency chain has ended.

AVC and HEVC reset detection inspects bounded parameter-set and IDR syntax. A
keyframe flag alone, an intra-looking picture, or HEVC CRA does not establish an
independent reset. Syntax inspection does not certify entropy decoding or every
picture in an arbitrary stream. Missing, corrupt, discontinuous or over-budget
dependencies refuse the affected operation instead of claiming complete custody.

Synthetic frames and MJPEG images remain independently encoded. Verified internal
sequence gaps and discontinuity flags do not manufacture prediction dependencies
for those formats.

## Eviction considers the survivors

Retention checks whether a proposed deletion would remove a predecessor needed by
a surviving chunk or buffered native P/B frame. It preserves those predecessors and
replans before publication. The irreversible preparation fence repeats the dependency
check together with the existing event, obligation, repair and object-reference holds.

Capacity pressure can require a whole unheld dependent group to be retired even when
its first chunk would satisfy the byte target. Only selections already authorized by
sensor or deployment quota pressure may grow forward to the next verified independent
boundary. Actual candidate bytes, deduplicated reclaimable digests and original
canonical reason hashes are carried through that expanded plan. A held successor or
live buffered dependency still blocks retirement.

Age-only expiry does not widen into younger footage. An entire ended, expired group
can still be reclaimed: predecessors do not receive permanent pins merely because
they once supported later pictures. During interrupted-retirement recovery, descendants
are considered before their ancestors, and successfully retired roots leave the
pass's index immediately. Existing canonical retirement intents remain the authority
for deletion; the new proof cannot create an intent.

New native AVC/HEVC keyframes begin fresh chunks when there is buffered footage.
Frame-count and byte ceilings still apply, and dependency verification still inspects
the actual retained syntax. Older count-bounded recordings use the same predecessor
verification without a format migration.

## Work bounds and native queries

Payload verification is lazy. The inventory index uses existing root identifiers;
it does not read every archived media object. A scanner has a cumulative limit of
256 chunk descriptors and 256 MiB of verified reads across all its chains and replans.
Event expansion shares its existing source-read budget. Each recovery pass, planning
pass and final preparation fence has a separate non-refillable balance, so a maintenance
tick can enter at most four such bounded stages. Metadata, access-unit and NAL parsing
have additional fixed limits.

Native H3/query hydration now consumes the retained predecessor closure through its
ordinary immutable read owner. It admits up to 16 predecessor chunks, 16 MiB of
additional whole-chunk reads, 64 access units and 16 MiB of encoded decoder input.
Event queries require the exact active event hold on every predecessor and continue
to return only cited frames inside the event interval. Ordered v3 receipts bind each
source range and hold proof. See [native visual hydration](NATIVE_VISUAL_HYDRATION.md)
for query authority, privacy, accounting and refusal behavior.

## Verification boundary

Ten regression functions in
`crates/fss-daemon/src/storage/retention/decode_closure/tests.rs` cover actual AVC/HEVC
pixel replay, event holds across reopen/release, quota pressure, age-only boundaries,
buffered predictions, stale preparation, interrupted recovery, malformed/missing
dependencies, work limits and colliding source identities.

The source and codec APIs were independently reviewed, and pinned
`nightly-2026-08-31` rustfmt parsed the changed files. Native test and production
typecheck attempts were killed while compiling unchanged Asupersync before daemon
diagnostics. These regressions are authored but unexecuted in this session; no native
release or field-camera qualification is implied.

```sh
cargo test --locked --offline -p fss-daemon --lib storage::retention::decode_closure::tests
```
