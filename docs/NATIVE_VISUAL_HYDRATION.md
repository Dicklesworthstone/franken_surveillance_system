# Native recorded footage in the H3 visual hydrator

The existing CLI H3 visual profile supports an exact native daemon footage import
or a current native event with active canonical source pins. Direct import requests
select an immutable media-chunk/import digest and zero-based frame indices. Event
requests select the event ID and its exact canonical revision witness; the reader
discovers the retained imports and cited frames through that event's current source
pins. The response contains bounded privacy-screened JPEG derivatives and provenance
for the actual native sources. This extends the existing visual profile; it does not
publish a new core H0–H4 descriptor or grant source/effect authority.

## What can be viewed

| Native source | Frame selection |
| --- | --- |
| MJPEG | Any verified JPEG frame |
| AVC / H.264 | A self-contained IDR with SPS/PPS, or a predicted frame with a verified reference chain from that IDR |
| HEVC / H.265 | A self-contained IRAP with VPS/SPS/PPS, or a predicted frame with a verified reference chain from that IRAP |

For a predicted frame, the reader searches backward for the nearest marked keyframe,
starting inside the selected immutable chunk and then admitting earlier canonical
publications for the exact sensor, stream, adapter and stream generation. It verifies
in-band configuration and random-access syntax, checks
deletion authority and the exact digest for every source frame in the range, and
requires consecutive sequence numbers. A discontinuity is allowed only at the starting
keyframe. Each access unit must complete one picture. A leading HEVC RASL picture
skipped by the decoder makes the range unavailable. Selection uses decode index so
a B picture emitted in a different display order still carries its own source identity.

A reconstruction admits up to 64 access units, 16 MiB of encoded input and 4,096 NAL
units per access unit. The per-picture coded pixel ceiling is the smaller of 4,194,304
and 134,217,728 divided by the range length, rounded down to whole macroblocks for AVC.
Decode work includes the encoded bytes and visible pixel count of every decoded picture.
A chunk that starts mid-GOP is viewable when its complete predecessor chain is still
authorized and retained. Discovery admits at most 16 predecessor chunks and 16 MiB
of additional whole-chunk reads, with each chunk's declared length checked before its
payload is loaded. The 64-access-unit and 16-MiB encoded-prefix limits apply across
the entire chain. All metadata, source reads and final rehashes also consume the
same immutable owner's cumulative allowance.

The predecessor index comes from the pinned canonical projection. Numeric publication
order is scoped by the complete source identity; a sanitized catalog name cannot join
unrelated cameras. Deleted, superseded, ambiguous or malformed publications cannot be
skipped to reach older bytes. Every boundary must preserve codec, consecutive source
sequence, monotonic receive order and the current privacy binding. Missing dependencies
refuse the complete request. Earlier pictures remain decoder inputs and do not become
additional requested frames.

Both `--allow-visual-hydration` and `CAP-AGENT-HYDRATE-H3-001` remain mandatory.
Existing limits remain: at most four frames, at most 512 KiB total encoded JPEG
bytes, maximum output dimension 1280, and at most 1 MiB complete serialized H3 output.
The sensor's current mask is applied before crop, resize or JPEG encoding. Native
AVC/HEVC also masks luma and conservatively covered 4:2:0 chroma cells before RGB
conversion, so an odd mask boundary cannot carry private colour into adjacent pixels.

Use an exact anchor precondition when binding the request to a known authority cut.
A supplied H0 descriptor pin for a native import is refused: that import has no
published H0 descriptor contract, and neither its chunk digest nor a source revision
can substitute for one. Event requests retain the existing exact event/session
descriptor admission when a descriptor is supplied.

Every supplied session must pass native read-only admission, including its current
grants, lifetime, workspace and complete anchor. A runtime-only session that cannot
be admitted in the evidence-clock domain refuses explicitly. Native import viewing
with explicit operator grants and no session remains supported. The final session
and ROOT-pin observation follows source closure without invoking caller callbacks.
These checks validate projection preconditions; they do not provide native durable
H2/H3 disclosure receipts or lifetime session-token charging. See
[session and descriptor binding](HYDRATION_DESCRIPTOR_BINDING.md) for exact scope.

Event-scoped H3 also accepts retained file imports. It joins the current event's
capsule citations to canonical ledger declarations and the completed import's
manifest. The manifest supplies the frame position across all capsule batches.
Only frames whose full capture interval falls inside the event can be returned.
An explicit index requires one unambiguous import and an exact citation. By
default, selection takes one cited frame from each matching import before a
second frame from any import, up to the existing request limit. An exact import
target retains its independent, explicitly requested frame selection.

## Viewing a retained native event

Use the existing `fss query --target evidence-hydration --level H3` request with
`--event-id` and `--revision-digest`, plus the existing capability and launcher
grants. The revision digest is the canonical EventHypothesis witness; it is not
the digest of the FSPP index wrapper.

Native discovery reads the complete current event, replays current canonical
projection authority once, and follows active `daemon:event:<event-id>` source
holds. It checks the event's exact object generation, wrapper, original witness,
source interval and contributing sensors. Each candidate then passes the ordinary
native import/catalog/deletion/privacy closure. Frame candidates must be explicitly
cited by raw-frame or whole-chunk digest and fall inside the event interval. A
sensor-bound citation cannot migrate to another camera. Identical bytes may occur
in several concrete frame positions; the returned identities describe those
positions without asserting a unique detector invocation.

Default selection gives each matching import one frame before taking another,
under one global maximum of four. Every returned frame carries its own source
import and native provenance. Explicit `--segment-indices` are accepted only when
the native event has one matching import, and only for cited positions. For an
exact frame in a multi-import event, use that receipt's `sourceImportId` as the
existing `--import-id` target.

This path currently requires active canonical source pins, which the daemon
producer creates for corroborated events. Unpinned native candidates refuse;
direct import viewing remains available when the caller knows the exact retained
import. Released or unrelated old-revision pins do not authorize source selection.
An unavailable or damaged current pinned source refuses the request even if an
output frame cap would have omitted it. The selected source set remains a bounded
view, not a claim that every event observation has been displayed.

Event wrapper/root/witness and active hold payloads are included in proof pointers.
All candidates, including sources omitted from output, share the immutable owner's
read allowance. The dedicated native media counter includes their source reads and
final rehashes; H3 reads it after final custody and session revalidation. Current
per-sensor masks apply before crop and encoding on every selected camera.

Cross-chunk reconstruction requires an exact active event hold for every predecessor,
including chunks before the event interval. The daemon's decode-aware event retention
publishes these holds. They authorize decoder inputs only: the event's interval,
sensor citations and selected frame indices still determine every returned image.
A released or missing predecessor hold refuses event hydration even when the source
bytes survive and an ordinary explicitly authorized footage query could read them.

## Source and privacy checks

A native source must close over all of the following:

- A current canonical FSPP footage import and its exact latest object revision.
- A live GOP root with matching publication generation, metadata digest, source
  digest, frame count, retained size and capture bounds.
- Complete mandatory catalog and permanent object-deletion history.
- The original verified FSMC chunk, exact logical stream and monotonic source-frame
  order, timestamps, flags, digest and length.
- The current sensor privacy declaration, its native wrapper and policy bytes.

Canonical projection replay defines import visibility and deletion aliases. A named
deletion followed by a same-content reimport does not erase the old ObjectId alias
semantics; a consumed alias cannot be used again to delete an unrelated later
publication. Surviving pack bytes alone cannot resurrect a retired or deleted source.

The immutable source owner is borrowed for the lifetime of the native import, so
cached bytes cannot be transferred to another read owner. Before returning output,
the owner rehashes selected native objects, rereads catalog/deletion authority and
checks the canonical ledger. Caller cancellation callbacks finish before the final
authority observation; the final observation and native closure use only the
retained context's cancellation state.

These reads open no writer, publication, recovery or repair handle. Corruption or a
torn catalog/deletion tail refuses the request without repairing storage.

## Native receipt

Independent frame receipts use `fss.hydration.native_h3_receipt.v1`. Predicted frames
contained in one chunk use `fss.hydration.native_h3_receipt.v2` and bind
`predictionStartFrameIndex` and the selected index within the exact source chunk.
Prediction across chunk boundaries uses `fss.hydration.native_h3_receipt.v3` with
an ordered `predictionChain`, from the first random-access input to the selected frame.
All three forms set
`sourceCapsuleDigest` to null and include `nativeSource`, binding:

- Original root ID, root-record digest and publication generation.
- Media-chunk/import digest, canonical import-metadata digest and commit sequence.
- Sensor, logical stream, stream generation, frame index and original sequence.
- Host-monotonic receive timestamp, codec, flags and exact original encoded bytes.
- Decoder/colour-transform identity and the complete privacy-screened RGB digest.

Each v3 chain entry binds its root ID and descriptor digest, publication generation,
whole-chunk/import digest, canonical metadata digest and commit sequence, exact first
frame index and count, first/last source sequence, and every consumed logical frame
digest. Event entries additionally bind the current hold payload proofs. Every
dependency is included in the response proof pointers. The selected frame's ordinary
`nativeSource` identity remains the requested target; `predictionStartFrameIndex` is
omitted for cross-chunk reconstruction. V1 and v2 canonical bytes and JSON shapes are
unchanged. Receipt and proof sizes participate in the existing complete-output budget.

The outer frame receipt also binds the observation anchor, current mask policy and
generation, crop/resize parameters, encoder receipt and exact returned JPEG digest.
Host-monotonic time is not presented as UTC or calibrated capture time. The image is
a derivative of retained source, not a new physical camera exposure.

Legacy file-import receipts keep their original canonical bytes and JSON shape.
The Rust receipt now represents source-capsule identity as optional to distinguish
the native source type truthfully.

## Cross-chunk verification — 2026-12-01

Twelve reference regressions cover actual reordered AVC/HEVC split-versus-whole
pixels and work, exact source spans, suffix resets, global frame/byte limits,
corruption and cancellation, and canonical predecessor ordering and alias barriers.
The changed Rust sources pass pinned nightly formatting and parsing and independent
API review. The locked native test build and a metadata-only production check were
both killed by signal 9 in unchanged `fss-core` before the changed sources were reached.
These tests remain authored but unexecuted; this change is not native runtime or
release qualification.

Ten CLI integration regressions additionally exercise real native AVC/HEVC chunk
publication, event retention and held predecessors outside the output interval,
exact RGB/JPEG parity with one-chunk replay, full and odd-pixel chroma masking,
source deletion/corruption/retirement/retargeting, final dependency rehash, shared
read/output budgets, and the actual MCP translator through the CLI parser and shared
library. These tests are also authored but unexecuted under the same host limitation.

```sh
cargo +nightly-2026-08-31 test --locked -p fss-reference --lib retained_source::native
cargo +nightly-2026-08-31 test --locked -p fss-cli --lib native_tests
```

## Verification and remaining scope

The initial implementation authored fifteen focused regressions for real daemon-produced JPEG
storage, no-write reads, privacy wrappers and masking, exact codec fixtures,
corruption, missing/torn catalogs and deletion logs, deletion/reimport aliases,
generation mismatches, budget exhaustion, conservative chroma masking and the final-callback privacy race.
They have not run in this session. The pinned build was killed in unchanged
`nix`; later host resets and shared disk exhaustion prevented native compilation
and pinned formatting. Independent source/API review found and corrected the
final-authority race, but is not a test-pass or release-qualification claim.

The immediate native checks are:

```sh
cargo +nightly-2026-08-31 check --locked --offline -p fss-cli --lib
cargo +nightly-2026-08-31 test --locked --offline -p fss-cli --lib native_tests
cargo +nightly-2026-08-31 test --locked --offline -p fss-cli --test hydration_h2_h3_contract
```

Complete native records and final rereads share the cumulative read allowance.
Pre-existing broad v2 cold epoch/header scans remain outside the new payload work
accounting claim. Mixed migrated legacy projection metadata, unpinned native candidate
discovery, complete descriptor integration and
cross-surface H0–H4 qualification remain separate work.

## Logical-frame deletion enforcement

An encoded frame can be permanently tombstoned by its own content digest while
the containing FSMC chunk remains retained. Native H3 checks that selected member
digest against canonical deletion authority and the permanent object-tombstone
log before frame verification or decoding. A surviving chunk does not authorize
the deleted frame. Repeated frame positions containing the same encoded bytes
are both refused.

The existing final catalog-byte observation includes the tombstone log, so a
deletion appended during processing still invalidates the result. The new
regression first verifies successful hydration of both positions, then covers a
logical-frame tombstone and verifies that both read refusals leave storage
unchanged. It has received independent source/API review and pinned nightly syntax
parsing for the three changed native files. Native test execution and format
compliance remain unverified after dependency builds exhausted host memory.
This check changes no receipt encoding or accepted codec profile.


## Native event discovery verification — 2026-11-29

Nine source-selection regressions and eight real daemon event-to-visual regressions
are authored. They cover exact current revision selection, cross-camera source and
privacy binding, numeric-index ambiguity, visual gates, deleted contributing imports,
logical-frame and full event-source deletion, callback corruption of the complete
event after decoding, and pricing of unselected discovery sources plus final rehashes. The earlier two daemon event-reader regressions remain in the same fixture.

These native tests have not executed. The pinned daemon build was killed by SIGKILL
in unchanged Asupersync, and the execution host then disappeared. The source was
recovered through GitHub, independently reviewed against the real APIs, and verified
by exact blob readback and manifest hashes. The five passing core event-envelope
tests and 44 passing tracker-component tests from the same session do not qualify
this native hydration implementation. Full integration and release qualification
remain open.
