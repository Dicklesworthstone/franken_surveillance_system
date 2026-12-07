# Catalog recovery and read-only custody observation

## Invalid lifecycle replay fails closed

Catalog recovery now applies the same lifecycle constraints as the writer:

- Publication requires an unused root identifier. A valid-CRC publish record cannot
  resurrect an already-tombstoned root or overwrite an earlier publication.
- Supersession requires a live predecessor and an unused successor identifier.
  A missing predecessor or duplicate successor refuses replay.
- Tombstoning requires an existing root that is not already tombstoned and a
  SHA-256 deletion reason. Normal identical writer retries remain idempotent:
  the writer returns without appending another journal transition.

Snapshot decoding also rejects duplicate root identifiers and checks the declared
record count against the available bytes before allocating the catalog. A correctly
checksummed snapshot cannot use an impossible count to request an enormous allocation.

## Read-only API

`fss_pack::ReadonlyCatalogSnapshot::decode(snapshot, journal, tombstones)` decodes
caller-supplied bytes with the production snapshot, journal and object-deletion
codecs. It never opens a writer, creates files, repairs storage or truncates a torn
journal. Incomplete frames, checksum errors, invalid sequencing and impossible
lifecycle transitions return errors.

The observation exposes root entries and permanent object-deletion reasons, plus a
digest binding snapshot presence and all three complete inputs. This is a byte
observation, not a grant of canonical authority or a promise of future retention.
The caller must bound and charge reads, distinguish a missing required file from a
valid empty file, pin the canonical source revision, and reobserve publication and
deletion state before releasing evidence. The input API does not perform those I/O
or authority steps on the caller's behalf.

This provides an immutable catalog reader for future native footage consumers.
The complete native H3 hydration pipeline is not part of this commit.

## Verification boundary — 2026-11-28

Before the execution environment became unavailable, 16 component tests passed on
pinned nightly-2026-08-31 against the authored production catalog writer, snapshot,
journal, read-only catalog and FSTD decoder changes. The run included the three
repository contract tests, writer/reader agreement through 96 publications and 64
supersession/deletion steps with compactions, malformed lifecycle transitions,
every single-byte corruption and nonempty proper prefix of an FSTD record, and a
checksummed snapshot with an impossible entry count. Shared canonical/hash tests
are included in that count. Boundary adapters covered error plumbing, extracted
timestamp/quota declarations and uninhabited types for unused convenience APIs.

After the outage, the authored source edits and tests were recovered through GitHub
and reviewed against the current writer. Final rustfmt bytes could not be compared
with the inaccessible workspace. Native formatting, Cargo compilation and integration
were not rerun on the recovered tree. The full CLI/daemon build previously received
SIGKILL while compiling unchanged asupersync 0.5.0, before the changed native APIs.
These component results do not qualify a release or the complete authority/custody
pipeline.

The native follow-up gate is:

```sh
cargo +nightly-2026-08-31 test --locked -p fss-pack --test readonly_catalog_contract
```
