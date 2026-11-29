# Native recorded footage in the H3 visual hydrator

The existing CLI H3 visual profile now supports an exact native daemon footage
import. Select its immutable media-chunk/import digest and zero-based frame indices.
The response contains bounded privacy-screened JPEG derivatives and provenance for
the actual native source. This extends the existing visual profile; it does not
publish a new core H0–H4 descriptor or grant source/effect authority.

## What can be viewed

| Native source | Supported independent frame |
| --- | --- |
| MJPEG | One verified JPEG frame |
| AVC / H.264 | A self-contained IDR access unit with in-band SPS and PPS |
| HEVC / H.265 | A self-contained IRAP access unit with in-band VPS, SPS and PPS |

The codec must produce exactly one independently decodable picture. A keyframe flag
alone cannot authorize missing configuration or inter-picture references. The
hydrator refuses those frames instead of guessing a neighboring GOP or decoding a
different frame.

Both `--allow-visual-hydration` and `CAP-AGENT-HYDRATE-H3-001` remain mandatory.
Existing limits remain: at most four frames, at most 512 KiB total encoded JPEG
bytes, maximum output dimension 1280, and at most 1 MiB complete serialized H3 output.
The sensor's current mask is applied before crop, resize or JPEG encoding. Native
AVC/HEVC also masks luma and conservatively covered 4:2:0 chroma cells before RGB
conversion, so an odd mask boundary cannot carry private colour into adjacent pixels.

Use an exact anchor precondition when binding the request to a known authority cut.
A supplied H0 descriptor pin for a native import is refused: that import has no
published H0 descriptor contract, and neither its chunk digest nor a source revision
can substitute for one. Native event-to-source discovery is not added here; event
targets retain the existing capsule/file-import resolver.

Every supplied session must pass native read-only admission, including its current
grants, lifetime, workspace and complete anchor. A runtime-only session that cannot
be admitted in the evidence-clock domain refuses explicitly. Native import viewing
with explicit operator grants and no session remains supported. The final session
and ROOT-pin observation follows source closure without invoking caller callbacks.
These checks validate projection preconditions; they do not provide native durable
H2/H3 disclosure receipts or lifetime session-token charging. See
[session and descriptor binding](HYDRATION_DESCRIPTOR_BINDING.md) for exact scope.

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

Native frame receipts use `fss.hydration.native_h3_receipt.v1`. They set
`sourceCapsuleDigest` to null and include `nativeSource`, binding:

- Original root ID, root-record digest and publication generation.
- Media-chunk/import digest, canonical import-metadata digest and commit sequence.
- Sensor, logical stream, stream generation, frame index and original sequence.
- Host-monotonic receive timestamp, codec, flags and exact original encoded bytes.
- Decoder/colour-transform identity and the complete privacy-screened RGB digest.

The outer frame receipt also binds the observation anchor, current mask policy and
generation, crop/resize parameters, encoder receipt and exact returned JPEG digest.
Host-monotonic time is not presented as UTC or calibrated capture time. The image is
a derivative of retained source, not a new physical camera exposure.

Legacy file-import receipts keep their original canonical bytes and JSON shape.
The Rust receipt now represents source-capsule identity as optional to distinguish
the native source type truthfully.

## Verification and remaining scope

Fifteen focused regression tests are authored for real daemon-produced JPEG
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
accounting claim. Mixed migrated legacy projection metadata, native inter-picture
reconstruction, native event-source discovery, complete descriptor integration and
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

