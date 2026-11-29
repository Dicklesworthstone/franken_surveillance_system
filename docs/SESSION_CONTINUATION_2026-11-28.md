# Continuation after the 2026-11-28 execution outage

## Recovery update for the current tree

The two unpublished work streams described below have now been reconstructed and
reviewed against current main: the [streaming scrubber](PACK_STREAMING_SCRUBBER.md)
is published in `df4e9146aa37eac3a33a714fecf2aeb78c70d6e4`, and
[native H3 visual hydration](NATIVE_VISUAL_HYDRATION.md) is present with canonical
deletion-alias replay, native provenance, current privacy enforcement and final
authority revalidation. The original lost patches are not an instruction to replace
these newer implementations. New regression sources remain unexecuted after another
compiler SIGKILL and host resource failures; the older component passes below do
not qualify the reconstructed source. The rest of this note preserves the original
outage and verification history.


## Published work

The snapshot follow-up is on main in commit
`73269e467b0478c92ddd77ced87dbcb078eab7d2`: a live catalog generation must match the
canonical import revision, and retained readback can succeed under recording
pressure without GOP writes or ring-cursor changes. Its two new native regressions
remain unexecuted. The catalog recovery/read-only observation change accompanying
this note is documented in [CATALOG_CUSTODY_OBSERVATION.md](CATALOG_CUSTODY_OBSERVATION.md).
Concurrent main changes present before these commits were preserved.

## Unpublished work to recover if the original workspace returns

Two larger work streams were implemented locally but could not be published before
the executor became unavailable. They must not be treated as landed features.

1. **Streaming background scrubber.** Local commit `39044d2` resumes within records
   and footers, charges failed reads/objects, verifies whole-pack and exact physical
   inventory in one sequential pass, preserves failure across a sweep, and checks
   inventory drift and cancellation at the final observation. Seventeen component
   tests passed against the original scanner and native format/hash/I/O code.
   Store/authority integration tests were authored but unexecuted. The tested
   `crates/fss-pack/src/scrubber/streaming.rs` SHA-256 was
   `dbc96eb139e22600869ad84a632d9bf6e8e38a0622d089523b564aca79718955`.
2. **Native H3 visual hydration.** Uncommitted CLI/reference changes admitted exact
   daemon FSMC sources through immutable pack custody, enforced native privacy
   wrappers before encoding, and emitted a distinct native provenance receipt.
   Nine native tests were authored, including JPEG/AVC/HEVC, closure, deletion and
   reimport cases. Full integration never ran. Object-target deletion aliases still
   need reconciliation with current projection semantics before publication.
   Self-contained AVC IDR/HEVC IRAP support was implemented; arbitrary inter-predicted
   frames were explicitly refused. Cold v2 history opening still has broader scan
   costs than the new per-read source bounds.

Local snapshot checkpoint `b5fb634` was superseded by the published snapshot follow-up;
do not blindly push it over main. Reconcile against current main before recovering
`39044d2` or the H3 work. The recovered catalog changes may overlap that local H3 diff.
`test-logs/` and `component-validation/` in the original task workspace held the exact
component receipts, source fingerprints and harnesses before the outage; their
continued availability has not been verified.

## Remaining native gates

The pinned check `cargo check --locked --offline -p fss-cli -p fss-daemon --lib` was
attempted with one Cargo job, one frontend job, zero debug info and no incremental
cache. The unchanged asupersync compiler was killed; shared disk and memory pressure
were also observed. No features, dependencies, toolchain pins or qualification gates
were changed to bypass the failure. Restore a usable native executor, verify the
recovered source against its recorded fingerprints, run the focused contract tests,
and then use the repository-owned qualification entrypoint for broader claims.
