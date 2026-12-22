# Performance ledger

Every entry MUST bind:

- implementation commit and dirty state;
- exact device/model/platform/accelerator generations;
- replay/corpus digest and workload distribution;
- baseline and candidate commands;
- semantic-equivalence evidence;
- latency/throughput/queue/energy/cost distributions;
- sample count, variance, and warm/cold state;
- changed operation-cost terms;
- retained benchmark artifacts;
- regressions and excluded conditions.

A lower wall-clock number without the same semantic work and output quality is not a win.

## PERF-001 — YOLOX-Nano optimized CPU executor (fss-bd99t)

- **Commit:** the `perf(exec)` commit carrying this entry (base `2c0cc07`), clean tree at
  measurement except for this ledger/status text.
- **Model:** `models/yolox-nano/yolox_nano.fmpk` (`sha256:5b656875…8c74`), 416x416, 286 IR nodes,
  522,553,408 Conv2d MACs, 8.38 M SiLU elements.
- **Workload:** the three pinned conformance inputs (`tests/yolox_support/cases.rs`:
  `synthetic_pattern`, `jpeg_colorbars`, `silhouette`), preprocessed exactly as in
  `tests/yolox_nano_conformance.rs`; graph execution only (preprocessing and NMS excluded).
- **Host:** rch worker `vmi1227854`, `AMD EPYC Processor (with IBPB)`, 10 logical CPUs, shared VPS;
  single-threaded; release profile, default target (x86-64 baseline, SSE2; no `target-cpu`).
  Baseline and candidate ran in the same process on the same worker.
- **Command:**
  `RCH_REQUIRE_REMOTE=1 rch exec -- cargo run --release --locked --offline --example yolox_profile -p fss-reference -- 5`
- **Samples:** 5 warm runs per case per backend (15 per backend).

| Backend | per-case medians (ms) | median of 15 (ms) | min (ms) |
|---|---|---|---|
| scalar reference (`ScalarExecutor::run`) | 3085.4 / 2775.7 / 3330.3 | 3085.4 | 2666.0 |
| optimized (`OptimizedGraph::run`) | 203.5 / 171.2 / 193.6 | 193.2 | 166.8 |

End-to-end speedup: **16.0x** (median of 15 vs median of 15). Predeclared target was >= 5x.
The shared worker is noisy: scalar samples span 2666–3462 ms, optimized 167–238 ms. An earlier
run of the unchanged scalar path on worker `ovh-a` gave 4069–4188 ms medians; numbers from
different workers are not comparable.

**Profile before (scalar, one-node programs, min of 3):** Conv2d 2073 ms (78.5%), SiLU 330 ms
(12.5%), Slice 126 ms, Concat 56 ms, rest < 25 ms each.
**Profile after (optimized, per-node programs incl. fused Conv2d+SiLU, min of 3; includes per-program
copy overhead, so it sums to 426 ms against 193 ms whole-graph):** Conv2d+SiLU 268 ms (104 fused
nodes), Slice 61 ms, Concat 49 ms, Add 11 ms, unfused Conv2d 10 ms, rest < 9 ms each.

**Semantic equivalence (countermetric 1):** maximum absolute deviation from the scalar reference is
**0** — outputs are bit-identical (`output_bits` digests equal for all three cases:
`db5d26e8…`, `eb2d10df…`, `f4784387…`). Certified in-tree by
`optimized_executor/tests.rs` (randomized differential tests, tolerance 0 ULP) and by
`tests/yolox_nano_conformance.rs` (both executors, identical output bits and post-NMS detections,
unchanged 1e-3 oracle tolerance).

**Memory (countermetric 2):** optimized measured peak live activation payload 4,849,024 bytes
(+27,648 bytes scratch) per run, plus 7,280,600 bytes resident prepared constants/packed weights
(prepared once at load, 21.7 ms). The scalar liveness plan's peak is 11,274,908 bytes, and the
scalar `ScalarExecutor::run` path materializes all 107,511,620 cumulative tensor bytes and copies the
~3.6 MB of weights into tensors per inference.

**Changed cost terms:** Conv2d via packed-weight 4x8 register tiles (vectorized, SSE2), 1x1
convolutions flattened to one GEMM row, depthwise row accumulation, bias+SiLU fused into the
convolution epilogue, SiLU series evaluated 8 elements at a time with exact power-of-two
reciprocals, direct strided layout copies, liveness release. Work units (`executed_macs`) and
cumulative-byte accounting are unchanged.

**Excluded:** multi-threading, `std::simd`, architecture intrinsics, `target-cpu` flags, and any
reassociation or approximation (all would change bits or policy). Arm64 not measured.

## PERF-002 — Scoped multi-threaded Conv2d in the optimized executor (fss-zczw0)

- **Commits:** `f2995fb` (implementation, 2^21 per-thread work floor) and `0ce4d65` (2^23 floor,
  profiler spawn-latency and CPU/wall output). The primary table was measured from the clean Git
  baseline of `0ce4d65` (`--clean-overlay --no-overlay`), i.e. no working-tree state.
- **Change:** `OptimizedGraph::run_threaded(inputs, budget, ExecThreads, cx)`. A Conv2d step's
  output units (`(n, group, MR-block)` or depthwise `(n, channel)` planes, contiguous in NCHW)
  are cut into `3 * threads` contiguous chunks with `split_at_mut`; the caller and `threads - 1`
  `std::thread::scope` workers take whole chunks from one bounded local queue. A step is split
  only when it carries at least 2^23 multiply-accumulate equivalents per thread (fused SiLU counted
  as 24 per element). All other operators, and `threads = 1`, run the unchanged loop on the
  calling thread.
- **Model/workload:** as PERF-001 (`models/yolox-nano/yolox_nano.fmpk`, 416x416, the three pinned
  conformance inputs, graph execution only).
- **Command (primary):**
  `RCH_REQUIRE_REMOTE=1 rch exec --base 0ce4d65 --clean-overlay --no-overlay -- cargo run --release --locked --offline --example yolox_profile -p fss-reference -- 7 --threads 1,2,4,8`
- **Host (primary):** rch worker `ovh-a`, `AMD Ryzen 7 5800X 8-Core Processor`, 16 logical CPUs,
  shared; `/proc/loadavg` 1-minute load **70–84** throughout (the host was oversubscribed about
  5x). Release profile, default x86-64 target. One process; the thread counts ran back to back.
- **Samples:** 7 warm runs per case per thread count (21 per count); one scalar run per case as
  the bit-identity oracle.

| Threads | per-case medians (ms) | median of 21 (ms) | min (ms) | process CPU / wall | max threads used by a step |
|---|---|---|---|---|---|
| 1 | 221.4 / 226.0 / 237.9 | 233.8 | 210.6 | 0.89 | 1 |
| 2 | 223.0 / 219.5 / 221.0 | 219.7 | 198.5 | 0.97 | 2 |
| 4 | 243.5 / 223.4 / 235.2 | 232.0 | 207.8 | 0.92 | 4 |
| 8 | 233.1 / 223.2 / 246.0 | 231.0 | 211.0 | 0.91 | 4 |

**Result: no wall-time speedup was measured.** Every difference is inside the spread of the
single-thread samples. Process CPU per wall time below 1.0 shows that this process did not
get even one full CPU. Scoped spawn latency on this host (`spawn_latency_us`, 200 spawns):
median 130 µs from spawn to thread start (max 19.6 ms); spawn plus join median 427 µs (max
20.0 ms). A split convolution step runs for about 1–20 ms, so each spawn costs a noticeable
fraction of the work it takes on.

**Other runs (same caveat, all on shared hosts under load):**

- `f2995fb` (2^21 floor), same command with `--base f2995fb`, `ovh-a`, load 62–63: medians
  214.1 / 228.4 / 258.4 / 272.2 ms for 1 / 2 / 4 / 8 threads, so more threads were slower.
- Working tree whose library matched `f2995fb` (only the profiler differed), plain
  `rch exec -- cargo run …`, worker `vmi1156319` (8 logical CPUs, load 6–9): medians
  184.6 / 361.0 / 419.8 / 369.9 ms. Process CPU per wall was 1.00 / 1.12 / 1.29 / 1.68 and total
  process CPU rose from 4.66 s to 15.5 s for the same 21 inferences. That is the overhead the
  2^23 floor removes.
- Supplementary run, not on rch: the rch-built `0ce4d65` example binary (same kernel generation
  `sha256:493514f6…`) executed on the local host (`AMD EPYC-Genoa Processor`, 16 logical CPUs,
  load 20–21): medians 171.7 / 172.3 / 169.0 / 167.2 ms for 1 / 2 / 4 / 8 threads, CPU/wall
  0.99 / 1.05 / 1.07 / 1.05, spawn start median 840 µs.

**Semantic equivalence:** `output_bits` digests are identical for every thread count and equal to
the scalar reference (`db5d26e8…`, `eb2d10df…`, `f4784387…`), and `bit_identical_outputs` is
`true` for 1, 2, 4 and 8 threads. In-tree certification: `optimized_executor/tests.rs`
(the seeded random-geometry generator of PERF-001 plus fused/uneven cases, threads
1, 2, 3, 4, 7 and 8, work floor disabled so that even tiny geometries split; 0 ULP) and
`tests/yolox_nano_conformance.rs::optimized_executor_is_bit_identical_for_every_thread_count`
(identical bits, output digest, inference identity, model digest, backend descriptor and
post-NMS detections for 1, 2, 3, 4, 7 and 8 threads).

**Memory:** peak live payload 4,849,024 bytes (1 thread) → 4,852,480 (2) → 4,859,392 (4 and 8);
scratch 27,648 → 44,032 bytes (one input panel per worker). Resident prepared bytes are unchanged
(7,280,600).

**Identity:** the thread count is not bound into the plan digest, the kernel labels, the model
digest, inference identities or receipts. It appears only in `OptimizedRunReport`
(`threads_requested`, `threads_used`). The kernel generation changed, as it does on every source
edit, and it is the same for every thread count.

**Decision:** multi-threading ships as an opt-in capability that is bit-identical by
construction (`fss-infer package-detect --threads N|auto`). The default stays 1 thread, because
no host available for this measurement showed a gain. Any speedup claim needs a measurement on an
uncontended host.

**Excluded / next:** a scoped worker set that lives for the whole inference would pay the spawn
cost once instead of per step, but the brief ruled out pools, so that needs an owner decision.
Other open items: a spatial (column-tile) partition for 1x1 convolutions, which avoids repacking
input panels per channel chunk, and threading the non-convolution steps (Slice, Concat, Add).

## PERF-003 — Verified custody chunks reused across sequential retained reads

- **Commit:** the `perf(retained)` commit carrying this entry (base `fb8441b`), measured on the
  working tree that commit records; release profile, default target (x86-64 baseline).
- **Host:** the session's cloud container, 4 logical CPUs, shared and loaded (load average
  2–3 during measurement); single-threaded decode. Numbers from other hosts are not comparable.
- **Workload:** FFmpeg `testsrc2` 1920x1080, 30 fps, libx264 High (`keyint=60:bframes=2`, 6 Mb/s),
  20 s, 600 access units, 15,030,081 bytes Annex-B: one 16 MiB custody chunk. Imported with
  `fss-file import --media-format annexb` (default limits), then
  `fss-file decode --segment 0 --segment-count 60 --interpretation ycbcr` (first 60 frames,
  every frame's luma/I420/Cb/Cr digests and receipt). One cold-process wall-clock sample per
  arm; the effect (3x) far exceeds the run-to-run spread observed on this host (< 10%).

| Arm | 60 frames (s) | per frame (ms) |
|---|---|---|
| baseline (`fb8441b`, every segment read re-reads and re-hashes its whole chunk) | 16.46 | 274 |
| candidate (`VerifiedChunkCache`, each chunk verified once per sequential range) | 5.54 | 92 |

**Context (same host):** the codec alone (`fss-codec-h264` `decode_annex_b`, no custody or
digests) decodes this content at 18.4 fps (54 ms/frame; H.265 Main equivalent 25.0 fps); a
1.5 MB import of the same picture size decoded at 116 ms/frame before the change, since its whole
chunk is only 1.5 MB. First-party SHA-256 measured about 200 MB/s here, so the four per-frame
receipt digests (about 6.2 MB) cost about 28 ms/frame; an unrolled SHA-256 variant gained only
5–25% within noise and was not adopted.

**Semantic equivalence:** identical `frame_i420_sha256` lines for all 60 frames between the two
arms. Every chunk is still digest- and length-verified before first use and every assembled
segment is still checked against its own digest; the cache is keyed by verified chunk digest and
length, so it can never serve other bytes (unit test
`a_verified_chunk_cache_reads_each_chunk_once_and_never_substitutes_bytes`). Root availability
and authority are still rechecked on every read.

**Changed cost terms:** SHA-256 over custody chunks per range drops from
`segments x chunk_bytes` to `touched chunks x chunk_bytes`; memory rises by at most two chunks
(32 MiB at the 16 MiB default) per open sequential reader. Applied to the H.264/H.265 range
decoders and the MJPEG readers of watch, the detector cascade, sensor health, package detection
and tolerant decode. Single-segment reads are unchanged.

**Excluded:** decoder parallelism, SIMD and SHA-256 changes. The remaining per-frame overhead
(receipt digests, privacy masking, I420 assembly, per-read authority revalidation) is not
optimized here.

**Finding (not changed):** a callgrind profile of `fss-file decode --segment-count 10` on this
import attributes 73% of all instructions to SHA-256. About 22% is `ReferenceDeployment::open`:
publication recovery (`LocalRootPublisher::recover` -> `check_reference` -> `StagingSpool::verify`)
re-reads and re-hashes every object a published root references, twice, so every CLI invocation
costs time proportional to all retained bytes (about 100 s per invocation for 10 GB at the
measured 200 MB/s). A further 29% is spool reads verifying the durable object format, which the
chunk check then hashes again. Changing verify-on-open or the double check alters the root-last
publication and custody contracts, so it is recorded here for the owners, not optimized.

## PERF-004 — H.264 inter prediction from a per-block reference window

- **Commit:** the `perf(retained)` commit carrying this entry (base `fb8441b`).
- **Host and workload:** as PERF-003. Codec-only harness: `fss_codec_h264::Decoder::decode_annex_b`
  plus `finish` over FFmpeg `testsrc2` 1920x1080 libx264 High (`keyint=60:bframes=2:threads=1`):
  a 2 s, 60-frame stream for wall time and a 0.5 s, 15-frame stream for callgrind.
- **Change:** `predict_4x4` evaluated every quarter-sample luma value with per-tap clamped,
  bounds-checked reads (up to 36 six-tap intermediates per centre sample). It now loads the
  block's 9x9 reference window once (direct row copies inside the picture, 8-228/8-229 clamping
  only near edges), evaluates the same 8.4.2.2.1 formulas from it with one shared grid of
  horizontal intermediates for the centre positions, copies full-sample vectors directly, and
  reads chroma from a 3x3 window.

| Metric | before | after |
|---|---|---|
| callgrind instructions, 15 frames | 7,143,087,136 | 4,314,563,563 (-40%) |
| codec wall time, 60 frames (best of 3, loaded host) | 18.4 fps | 27.3 fps |

**Semantic equivalence:** bit-exact. The per-sample clamped predictor stays in the crate as the
test-only reference (`predict_block`), and `windowed_prediction_equals_the_per_sample_reference`
compares the two on 12,000 random pictures, positions and vectors (including blocks far outside
the picture); all FFmpeg-oracle conformance fixtures still match frame for frame.

**Excluded:** a line-at-once deblocking rewrite measured 3% more instructions and was not kept;
partition-level (8x8/16x16) prediction, SIMD and threading are not attempted. End-to-end retained
decode is dominated by SHA-256 (PERF-003 finding), so its wall time moved only from 5.54 s to
5.39 s for the PERF-003 workload.

## PERF-005 — H.265 inter interpolation from a per-block reference window

- **Commit:** the `perf(h265)` commit carrying this entry (base `11e941d`).
- **Host and workload:** as PERF-004, with FFmpeg `testsrc2` 1920x1080 libx265 Main
  (`keyint=60:bframes=2:pools=1:frame-threads=1`): 2 s / 60 frames for wall time, 0.5 s / 15
  frames for callgrind, decoded by `fss_codec_h265::Decoder::decode_nal` over every NAL.
- **Change:** `interpolate` read every filter tap through a clamped closure and selected the
  luma/chroma coefficient table per tap. It now loads the `(w + taps - 1) x (h + taps - 1)`
  reference window once per block (row copies inside the picture, 8-228/8-229 clamping only near
  edges), filters with the selected coefficient rows by plain indexed loops, and applies the
  block's weighted-prediction rule (8.5.3.3.4) through one monomorphised per-block store instead
  of a per-sample dispatch.

| Metric | before | after |
|---|---|---|
| callgrind instructions, 15 frames | 6,423,933,962 | 5,345,121,393 (-17%) |
| codec wall time, 60 frames (loaded host, best of 3) | 25.0 fps | 26.7 fps |

**Semantic equivalence:** bit-exact. The previous interpolation stays as the test-only
`interpolate_reference`; `windowed_interpolation_equals_the_per_sample_reference` compares them on
6,000 random planes, block shapes and vectors (including blocks far outside the picture), and all
FFmpeg-oracle conformance fixtures still match.

**Remaining profile:** inter prediction is 44% of instructions (inherently the 8-tap separable
filter in scalar 32-bit arithmetic; the x86-64 baseline has no 32-bit SIMD multiply), SAO 20%,
inverse transform 9%. Not attempted: SIMD, i16 first-pass arithmetic, partition scratch reuse.

## PERF-006 — H.265 SAO interior fast path and row-wise inverse transform

- **Commit:** the `perf(h265)` commit carrying this entry; host and workload as PERF-005.
- **Changes:** (1) SAO (8.7.3): a sample whose four neighbours lie inside its own CTB, in a CTB
  with no PCM or transquant-bypass block, skips the per-sample `no_filter`, picture-boundary and
  slice-boundary checks, which cannot apply there (one CTB belongs to one slice and lies inside
  the picture); every other sample takes the unchanged full path. (2) The 1-D inverse transform
  accumulates each nonzero input's matrix row into exact `i64` sums instead of re-scanning all
  inputs per output; integer addition makes the order irrelevant and the bound
  (|coefficient| <= 90, |input| < 2^31, n <= 32) excludes overflow.

| Metric | before (PERF-005) | after |
|---|---|---|
| callgrind instructions, 15 frames | 5,345,121,393 | 4,683,435,588 (-12%; -27% vs 6,423,933,962 before PERF-005) |

**Semantic equivalence:** bit-exact. The previous SAO stays as the test-only `apply_reference`;
`fast_sao_equals_the_per_sample_reference` compares them on 300 random pictures with random SAO
types, offsets, classes and band positions, random raster slice layouts with and without
cross-slice filtering, and random unfiltered blocks. All FFmpeg-oracle conformance fixtures
(SAO, slices, PCM, lossless) still match.

## PERF-007 — Lazily sealed H.264/H.265 frame receipts

- **Commit:** the `perf(decode)` commit carrying this entry (base `41fa9a0`); host as PERF-003.
- **Workload:** FFmpeg `color` 1920x1080 30 fps background with one 160x160 white box moving
  80 px/s (libx264 High, `keyint=60:bframes=2`, MP4, 300 frames), imported with a capture hint;
  `fss-event watch --stream-dwell --segment-count 150 --interpretation ycbcr` over the whole
  frame. Release builds of the base and candidate, alternated twice each.
- **Change:** every decoded inter-coded picture computed four SHA-256 receipt digests (luma,
  packed I420 built by concatenating the planes, Cb, Cr), about 6 MB hashed per 1080p frame,
  although streaming analysis, watch, sensor health, tolerant decode and skipped cascade frames
  never read them. The frame now keeps the receipt's other fields and seals the digests from
  its served planes on the first `receipt()` call (`OnceLock`; I420 through a streaming hasher,
  no concatenation). Cheap `segment_index`, `capsule`, `capsule_digest` and `dimensions`
  accessors serve those consumers.

| Arm | 150 frames (s), two runs |
|---|---|
| base | 14.64, 14.60 |
| candidate | 9.40, 9.82 (-35%) |

**Semantic equivalence:** identical `analysis_digest`; the sealed receipt is a pure function of
the frame, so receipt bytes are unchanged wherever they are read (all FFmpeg-oracle digest
tests read sealed receipts). Frame equality compares the receipt fields and planes, never the
sealing state (`lazily_sealed_receipts_are_identical_and_do_not_affect_equality`).
`fss-file decode`, which prints every digest, is unchanged in cost.

## PERF-008 — H.264 whole-macroblock prediction for uniform whole-sample motion

- **Commit:** the `perf(h264)` commit carrying this entry (base `3ecf5c7`); host as PERF-003.
- **Workloads:** (a) the PERF-007 scene (static 1080p background, one moving box; libx264 High,
  B-pictures with x264's default implicit weighted bi-prediction), codec-only over 150 and 20
  frames and end-to-end `--stream-dwell` over 150 frames; (b) the PERF-004 `testsrc2` stream.
- **Change:** every inter macroblock was predicted as sixteen independent 4x4 blocks per list.
  When one list's motion is a single vector for the whole macroblock and that vector is a whole
  sample in luma and chroma (both components multiples of 8 quarter-samples) with the source
  inside the picture, the sixteen block predictions are now read directly from the reference
  (`gather_macroblock`) and combined by the unchanged default, implicit or explicit weighting;
  a single-list macroblock without explicit weighting is one direct 16x16 + 2x8x8 copy
  (`copy_macroblock`). Static backgrounds (skipped and direct macroblocks with zero motion)
  are the common case in surveillance video.

| Metric | before | after |
|---|---|---|
| (a) callgrind instructions, 20 frames | 5,053,470,787 | 3,375,190,056 (-33%) |
| (a) codec wall time, 150 frames (two alternated runs) | 26.1 / 33.0 fps | 39.1 / 50.6 fps |
| (a) end-to-end stream dwell, 150 frames | 9.79 / 9.68 s | 7.51 / 7.73 s |
| (b) callgrind instructions, 15 frames | 4,314,567,051 | 3,282,332,908 (-24%) |

**Semantic equivalence:** bit-exact. `macroblock_copy_equals_sixteen_block_predictions`
compares both fast paths with sixteen `predict_4x4` calls on 3,000 random macroblocks and
vectors (half whole-sample); they decline every fractional or out-of-picture case. All
FFmpeg-oracle conformance fixtures (weighted prediction, B-pictures, direct modes) still match,
and the end-to-end analysis digest is unchanged.

## PERF-009 — Single-pass manifest verification and reference memoization in `classify_roots` (fss-7549c / fss-kx7gu)

- **Commit:** `79e1ba92` carrying `StagingSpool::verify_and_read` (`crates/fss-object/src/spool/mod.rs`)
  and `ReferenceCheck::check_and_read_manifest` + `checked_references` memoization
  (`crates/fss-publication/src/local/mod.rs`).
- **Host:** host-independent deterministic operation-cost counters (`read_count` and SHA-256
  verifications inside `StagingSpool` / `LocalRootPublisher::open`); wall-clock timing is excluded
  (exact read/hash counts do not depend on CPU speed or load).
- **Command:** `cargo test --locked --offline -p fss-publication --test doctor0_open_regression`
- **Samples:** deterministic exact operation counts (`1` run per regression case in
  `doctor0_open_regression.rs`, zero variance across runs).
- **Context (PERF-003 finding):** during `LocalRootPublisher::open` (`classify_roots`), every
  published root manifest was previously read and SHA-256 hashed twice in `classify_roots`
  (`check_reference` -> `StagingSpool::verify` followed immediately by `manifest_body` ->
  `StagingSpool::read`), and every shared child or transitive descendant object referenced across
  $K$ root slots and $P$ fixed-point passes was re-read and re-hashed $K \times P$ times during
  `classify_roots` in addition to `StagingSpool::open`.
- **Change:** (1) `StagingSpool::verify_and_read` verifies an object, places its durable verification
  hold, and returns the verified payload bytes in a single disk read and SHA-256 pass;
  `LocalRootPublisher::check_and_read_manifest` uses it when loading candidate root manifests.
  (2) `classify_roots` memoizes `ContentDigest -> Result<(), BlockReason>` in `checked_references`
  across candidate root manifests, direct children, and transitive descendants across all
  fixed-point passes so each unique reachable digest is verified at most once in `classify_roots`.

| Operation cost term (per `LocalRootPublisher::open`) | before | after |
|---|---|---|
| Root manifest reads + SHA-256 hashes (root referenced by $M$ other roots) | $3 + M \times P$ | $2$ (`1` in `StagingSpool::open` + `1` in `classify_roots`) |
| Shared child object reads + SHA-256 hashes (referenced by $K$ roots across $P$ passes) | $1 + K \times P$ | $2$ (`1` in `StagingSpool::open` + `1` in `classify_roots`) |

**Semantic equivalence:** identical `LocalRecoveryReport`, identical durable verification holds
on all verified manifests and children, and identical post-classification corruption detection
between `StagingSpool::open` and `classify_roots`. Certified in-tree by
`crates/fss-publication/tests/doctor0_open_regression.rs`:
`verify_failure_after_classification_breaks_the_root_not_the_open` (`reads == 2`) and
`shared_child_and_multi_pass_roots_verify_each_digest_once_in_classify_roots` (3 roots sharing a
child + 1 broken root forcing 2 fixed-point passes: `read_count == 2` for every intact object,
down from `7`).

## PERF-010 — Zero-copy privacy-dominant `Arc<MaskedFrameView>` 4-consumer spine (`RC-21` / `RC-T12`)

- **Commit:** working tree on top of `bfe9e2ee6` (`RC-21` / `RC-T12` implementation in
  `crates/fss-reference/src/ingest/privacy_mask/enforce.rs`,
  `crates/fss-reference/src/ingest/sensor_health.rs`,
  `crates/fss-reference/src/observer_net/firewall.rs`,
  and `crates/fss-daemon/src/perception/privacy.rs`).
- **Workload:** 8 consecutive 1080p (`1920x1080`) 4:2:0 YCbCr frames fanned out across 4 concurrent
  downstream consumers (Stage 1 optical health, Stage 2 motion-ROI, Stage 3a perception/ML, and
  thumbnail/preview/observer egress) with an active `320x240` neighbor privacy mask policy.
- **Host:** host-independent exact allocated/resident pixel byte accounting (`0` variance across runs;
  wall-clock noise excluded).
- **Command:** `bash scripts/e2e/rc_t12_masked_frame_spine_e2e.sh`
  (runs `cargo test --locked --offline -j 8 -p fss-daemon --test masked_frame_view_compile_fail` and
  `cargo test --locked --offline -j 8 -p fss-daemon --test masked_frame_view_zero_leak`).
- **Samples:** deterministic exact byte counts across `8` 1080p frames x `4` consumers.

| Operation cost term (per 1080p frame, 4 consumers) | legacy 4x RGB clone baseline | `Arc<MaskedFrameView>` spine | delta |
|---|---|---|---|
| Peak allocated pixel bytes (all 4 consumers access RGB) | `24,883,200` B (`4 * 6,220,800` B) | `9,331,200` B (`3,110,400` B YUV420 + `1 * 6,220,800` B lazy `OnceLock` RGB) | **`-62.5%`** (target `>= 60%`) |
| Peak allocated pixel bytes (luma/YUV420-only tick, RGB unmaterialized) | `24,883,200` B | `3,110,400` B | **`-87.5%`** |
| Extra pixel buffer copies per downstream consumer | `3` full-frame RGB copies (`18,662,400` B) | `0` (`Arc::clone` + identical `masked_rgb().as_ptr()`) | **`-100.0%`** |

**Semantic & privacy equivalence (countermetrics):**
- **Bit-identical pixel equivalence (`0-LSB` delta):** `rc21_zero_leak_canary_across_all_consumers_and_0_lsb_unmasked_equivalence`
  verifies 0-LSB byte-exact equality of both `masked_luma()` and `masked_rgb()` against legacy
  `MaskBinding::apply_luma` / `apply_rgb`, plus `0` surviving `#FF00FF` / `Y=255` canary pixels
  across all 5 downstream boundaries (Stage 1 optical health, ROI crop, `PerceptionEngine::mask_frame_view`,
  redacted thumbnail, and decoded `EgressMediaGate` JPEG).
- **Compile-time non-bypassability:** `masked_frame_view_compile_fail` verifies with real `rustc`
  (plus a mandatory compile-pass positive control) that reading `SealedRawFrame.pixels`, constructing
  `MaskedFrameView` directly, or passing `SealedRawFrame` into `screen_optical_quality_from_masked_view`
  or `EgressMediaGate::prepare_from_masked_view` are compile errors (`E0616`/`E0609`, private fields, `E0308`).
- **Excluded:** wall-clock SIMD YCbCr->RGB vectorization speedups (deferred to `RC-23`).

## PERF-011 — Pure-Rust `core::simd` INT8/Group-INT4 executor, E-Graph fusion, persistent morsel pool, MV/CBP pre-gate & 2nd `.fmpk` crop verifier (`RC-20` / `RC-T09a`)

- **Commit:** working tree on top of `d961b4303` (`RC-20` / `RC-T09a` implementation across
  `crates/fss-model-ir/src/quantization.rs`,
  `crates/fss-codec-h264/src/mv_cbp_gate.rs`,
  `crates/fss-codec-h265/src/mv_cbp_gate.rs`,
  `crates/fss-reference/src/optimized_executor/egraph_fusion.rs`,
  `crates/fss-reference/src/optimized_executor/quant_simd.rs`,
  `crates/fss-reference/src/ingest/roi_crop.rs`,
  `crates/fss-reference/src/crop_verifier_package.rs`,
  and committed `models/fss-crop-verifier/fss_crop_verifier_v1.fmpk`).
- **Models:**
  1. `models/yolox-nano/yolox_nano.fmpk` (`sha256:5b6568750faa375de3742e5eb310fbd4e22ff26e1ba727f193b79ab984a68c74`), 416x416, 286 IR nodes, 522,553,408 Conv2d MACs, `model_family:yolox-nano-cspdarknet:v1`.
  2. `models/fss-crop-verifier/fss_crop_verifier_v1.fmpk` (`sha256:ff7bd44bad7df77b42e2453580b8ce91a046b3f48fef331e7311543a5aebf372`), `MOD-FSS-CROP-VERIFIER-001`, 64x64 RGB crop classifier, `model_family:depthwise-separable-crop-verifier:v1` (`INV-055` disjoint failure domain).
- **Workloads:**
  - Full-frame `yolox_nano.fmpk` on pinned conformance `silhouette` input (`tests/yolox_support/cases.rs`, 416x416 letterbox) across `threads = 1, 2, 4, 8` (`5` warm runs per `(mode, threads)` after `1` warmup run).
  - Stage 2 zero-copy active-ROI luma SAD cropper on `1920x1080` `Arc<MaskedFrameView>` (`20` warm runs).
  - End-to-end H.264 MV/CBP pre-gate + YOLOX-Nano INT8 over real FFmpeg `static_120f.h264` (`120` frames, 30 fps, `<= 2.0 s` forced heartbeat).
  - 2nd independent `.fmpk` crop verifier `64x64` crop inference (`20` warm runs on foliage & upright person crops).
- **Host:** `AMD Ryzen Threadripper PRO 5995WX`, process affinity pinned to 32 logical CPUs (`48-63,112-127` = 16 physical cores, SMT2, `nice=5`), shared loaded workstation (`loadavg = 15.33–17.53` during baseline SSE2 runs; `loadavg = 66.12` during `x86-64-v3` run). Because this host is heavily contended (even unchanged `ScalarExecutor` took `7,761 ms` vs `3,085 ms` in `PERF-001`, and unchanged `OptimizedGraph` took `108–1525 ms` depending on load), same-process in-run comparisons and CPU-time ratios are reported alongside raw wall-clock latency.
- **Commands:**
  - Baseline x86-64 (SSE2, `0` `libm::fmaf` calls):
    `RCH_ENABLED=false cargo run --release --locked --offline -j 8 -p fss-reference --example rc20_benchmark -- --runs 5`
  - AVX2+FMA (`x86-64-v3`, `68` hardware `vfmadd*ps` instructions, `#![forbid(unsafe_code)]`):
    `CARGO_TARGET_DIR=/data/cargo-targets/rc20-v3 RUSTFLAGS="-C target-cpu=x86-64-v3" RCH_ENABLED=false cargo run --release --locked --offline -j 8 -p fss-reference --example rc20_benchmark -- --runs 5`
  - Full E2E harness:
    `bash scripts/e2e/rc_t09a_ml_speed_and_oracle_e2e.sh --working-tree`

### Full-frame YOLOX-Nano (`silhouette`, 5 warm runs/arm, baseline `x86-64` SSE2, `loadavg = 15.33`)

| Executor / Mode | Resident weights | 1T median / CPU (ms) | 2T median / CPU (ms) | 4T median / CPU (ms) | 8T median / CPU (ms) | Top-1 person row / score / IoU vs F32 | Steady-state slot reallocs |
|---|---|---|---|---|---|---|---|
| `OptimizedGraph` F32 (0-ULP ref) | `7,280,600` B | `911.8` (`loadavg=45`) | — | `108.28` / `302.0` | — | `3236` / `0.8840` / `1.0000` | N/A |
| `OptimizedQuantGraph` `SymmetricInt8PerChannel` | `1,004,856` B (`-86.2%`) | `162.76` / `164.0` | `107.63` / `148.0` | `114.31` / `178.0` | `136.60` / `238.0` | `3236` / `0.8698` (`Δ=0.014`) / `0.9851` | **`0`** |
| `OptimizedQuantGraph` `GroupWiseInt4WeightOnly{32}` | `720,952` B (`-90.1%`) | `141.67` / `132.0` | `126.43` / `154.0` | **`90.92`** / `150.0` | `99.10` / `184.0` | `3236` / `0.8300` (`Δ=0.054`) / `0.9192` | **`0`** |
| `OptimizedQuantGraph` `FastF32Simd` | `3,620,156` B (`-50.3%`) | `118.02` / `122.0` | `119.07` / `154.0` | `113.55` / `170.0` | `152.30` / `242.0` | `3236` / `0.8840` (`Δ=0.000`) / `1.0000` | **`0`** |

*(Supplementary `x86-64-v3` AVX2+FMA measurement at extreme contention `loadavg = 66.12`, 54 runnable processes on 16 physical cores: `OptimizedGraph` 4T `1525.75 ms` wall / `1314 ms` CPU vs `FastF32Simd` 1T `899.65 ms` / `866 ms` CPU (`-34.1%` CPU), `GroupWiseInt4{32}` 2T `903.27 ms` / `1010 ms` CPU (`-40.8%` wall), and `SymmetricInt8PerChannel` 4T `1133.48 ms` / `1020 ms` CPU, 8T `1116.58 ms` / `990 ms` CPU (`-26.8%` wall).)*

### Cascade & 2nd Verifier Metrics (baseline `x86-64` SSE2, `loadavg = 15.33–17.53`)

| Pipeline Stage | Target (`RC-20`) | Measured | Status / Notes |
|---|---|---|---|
| Stage 2 zero-copy `1080p` luma ROI crop (`Arc<MaskedFrameView>`) | `< 0.2 ms`, 0 RGB copy | **`0.1141 ms`** (`loadavg=17.5`, `full_rgb_materialized=false`) | **PASS** (sequential SIMD `Simd<u8,16>->Simd<u16,16>` row scan) |
| H.264 MV/CBP pre-gate + YOLOX-Nano INT8 (`static_120f.h264`, `<= 2.0 s` heartbeat) | `>= 80%` skip, `>= 100` effective FPS | **`98.3%` skip** (`119/120` decode bypasses, `2` heartbeats), **`427.0` effective FPS** (`281.04 ms` for 120 frames) | **PASS** (`4.27x` above target) |
| 2nd `.fmpk` crop verifier (`MOD-FSS-CROP-VERIFIER-001`, 64x64 INT8) | `<= 15 ms` | **`0.331 ms`** (`0.453 ms` at `loadavg=17.5`, `0.751 ms` at `loadavg=66.1`) | **PASS** (`45x` faster than target; `foliage=BenignFoliage(1.000)`, `person=Person(1.000)`, `max_prob_delta=0.00000`) |

**Changed operation-cost terms:**
- Compile-time E-Graph fusion (`egraph_fusion.rs`) eliminates `112` nodes on YOLOX-Nano (`Focus2x2` collapses `8` strided `Slice` + `1` `Concat(axis=1)` into `1` single zero-copy pass; `104` `Conv2d+SiLU` fused into epilogues; `fold_conv_batchnorm_weights` certified `<= 1e-6` normalized error).
- Packed weight footprint drops `7.28 MB -> 1.00 MB` (`-86.2%`, `SymmetricInt8PerChannel`) and `720.9 KB` (`-90.1%`, mixed-precision `GroupWiseInt4WeightOnly{32}` packing heavy `taps >= 128 && c_out >= 64` layers into 4-bit nibbles with overflow-free 32-tap `Simd<i16, 8> -> Simd<i32, 8>` inner loops while holding narrow stem/head boundary layers in per-channel INT8).
- Region-owned `PersistentQuantPool` inside `QuantScratchArena` eliminates per-frame/per-layer thread spawns (`0` steady-state slot reallocations; strict RAII `request -> drain -> finalize` in `Drop`).
- Zero-allocation 64-bit per-frame weight/scale integrity check replaces 2 MB/frame SHA-256 while retaining full SHA-256 `verify_quantized_integrity()` at `prepare()` and audit time; `mul_add_simd8` eliminates all `libm::fmaf` calls on baseline `x86-64` while emitting hardware `vfmadd*ps` on `x86-64-v3`.
- Compressed-domain H.264 100% `P_Skip` entropy fast path bypasses pixel reconstruction & deblocking on `119/120` static frames with `0-LSB` DPB parity while enforcing mandatory `<= 2.0 s` full-frame heartbeats (`certifies_absence_during_skip == false`).

**Semantic equivalence & fallback proofs (countermetrics):**
- **Thread determinism:** identical SHA-256 output digests across `threads = 1, 2, 4, 8` for all three modes on both YOLOX-Nano and `MOD-FSS-CROP-VERIFIER-001`.
- **Oracle parity:** YOLOX-Nano F32 reference matches pinned offline ONNX Runtime goldens (`models/yolox-nano/conformance.txt` via `tests/yolox_nano_conformance.rs`); `FastF32Simd` matches F32 reference with `IoU = 1.0000, score_delta = 0.00000`; `SymmetricInt8PerChannel` hits `IoU = 0.9851, score_delta = 0.01419` (same anchor row `3236`); `GroupWiseInt4WeightOnly{32}` hits `IoU = 0.9192, score = 0.8300` (same anchor row `3236`, 0 dropped threat boxes); `MOD-FSS-CROP-VERIFIER-001` `OptimizedGraph` matches `ScalarExecutor` `0-ULP` and INT8 matches with `max_prob_delta = 0.00000`.
- **Automatic fail-safe fallback:** injecting `f32::NAN` activation (`NonFiniteInputActivation`) or flipping a quantized scale bit (`CorruptQuantizedChecksum`) triggers immediate automatic fallback to `ScalarExecutor`, reproducing exact `0-ULP` F32 output digests.
- **Slow-crawl safety & model-family independence:** `mv_cbp_gate_tests` proves `< 2 px/frame` crawling targets are caught within `<= 2.0 s` (`0` misses); `second_verifier_independence_tests` proves disjoint `model_family_generation` corroboration and foliage/pet disagreement suppression with `knowledge_state == "conflicted"` and preserved raw evidence handles.

**Retained artifacts:** `qualification-artifacts/reality-check-2026-12-12/rc-t09a/`.

**Excluded / honest qualification caveats:**
- Absolute `<= 40 ms` 4-core full-frame YOLOX-Nano wall-clock latency (`--strict`) could not be certified on this shared workstation due to persistent `loadavg = 15–74` across 16 pinned physical cores (`OptimizedGraph` itself slowed 4–10x vs `PERF-001`); certifying absolute `<= 40 ms` wall-clock requires an uncontended native DSR host (`scripts/e2e/rc_t09a_ml_speed_and_oracle_e2e.sh --strict` with `-C target-cpu=x86-64-v3` or ARM64 NEON).
- Live Python `onnxruntime` package is not installed in this offline container; YOLOX-Nano ONNX Runtime parity is anchored against the committed pinned offline ONNX Runtime goldens (`models/yolox-nano/conformance.txt`), while `MOD-FSS-CROP-VERIFIER-001` is a first-party pure-Rust `.fmpk` verified `0-ULP` against `ScalarExecutor`.

## PERF-012 — 3-binary consolidation (49 -> 3), 82.5K LOC `fss-qual-sim` extraction & compact wire envelopes (`RC-10` / `RC-T15`)

- **Commit:** working tree on top of `main` (`RC-10` / `RC-T15` across `crates/fss-qual-sim/`,
  `crates/fss-cli/Cargo.toml`, `crates/fss-cli/src/{main.rs,multicall.rs,legacy_bins.rs,compact_envelope.rs,fss_cmd.rs,session_cmd.rs,status_cmd.rs,orient_cmd/*,unified/mod.rs}`,
  and `crates/fss-cli/tests/{binary_consolidation_tests.rs,compact_envelope_tests.rs}`).
- **Workload:**
  - Workspace binary count and dev executable footprint (`cargo metadata --no-deps --format-version 1 --offline` + built `debug/` executables).
  - Production crate source audit across all 11 core/runtime/CLI/daemon crates (`2,496` production `.rs` files).
  - Real `ReferenceDeployment` with ingested 8-frame MJPEG clip, active `PrivacyMaskPolicy` `(0,0,64,48)`, and published `WatchReport` event: full vs `--compact` JSON wire payloads on `fss session open`, `fss session orient`, and `fss session orient --view pulse`.
- **Host:** deterministic host-independent byte/LOC/target counts (`0` variance across runs).
- **Command:** `bash scripts/e2e/rc_t15_binaries_envelopes_cli_e2e.sh --working-tree`
- **Samples:** deterministic exact byte and structural counts (run `20261214T095424Z`).

| Metric | Before (`HEAD` pre-`RC-10`) | After (`RC-10` / `RC-T15`) | Delta |
|---|---|---|---|
| Default workspace `[[bin]]` targets | `49` (`48` in `fss-cli` + `1` in `fss-daemon`) | **`3`** (`fss`, `fss-mcp`, `fss-daemon`; `autobins = false`) | **`-93.9%`** (`16.3x` fewer binaries) |
| Built dev executable footprint | `~13–15 GiB` across `49` bins (`2.46 GiB` for just `8` bins) | **`1,192,302,088 B` (`1.11 GiB`)** total (`fss`: `489.9 MB`, `fss-mcp`: `391.2 MB`, `fss-daemon`: `311.2 MB`) | **`~-91%`** (`~11–13x` smaller target footprint) |
| Production `*slo_*.rs` + qual simulators in prod `src/` | `32` modules / `82,452 LOC` (`29` `*slo_*.rs` = `72,835 LOC` + `model_quality_proof.rs` + `transcript_equivalence.rs` + `universal_dispatcher`) | **`0` files / `0 LOC`** in prod crates (all moved to L7 `crates/fss-qual-sim`, zero prod dep links) | **`-100.0%`** (`-82,452 LOC` out of prod crates) |
| Ambient `std::time` leaks in `crates/fss-core/src/` | `8` files (`36` calls inside `slo_*.rs`) | **`0`** files / **`0`** hits | **`-100.0%`** |
| `fss session open --json` wire payload (real watch fixture) | `64,393 B` (`~16,098` tokens) | **`3,569 B`** (`--compact`, includes full 7-digest `contractBasis` once + `contractBasisDigest` + `SemanticCompressionReceipt`) | **`-94.5%`** (`18.0x` smaller, `<= 4,096 B`) |
| `fss session orient --json` wire payload (subsequent turn) | `~64 KB` (repeated full 7-digest `contractBasis`) | **`2,975 B`** (`--compact`, digest-only `contractBasisDigest` + priced `contractBasis` hydration handle) | **`-95.4%`** (`21.6x` smaller, `<= 4,096 B`) |
| `fss session orient --view pulse --json` wire payload | `~12–48 KB` | **`1,453 B`** (`--compact`, zero omitted protected worlds/contradictions/gaps/obligations/warnings) | **`-97.7%`** (`<= 1,536 B`) |

**Semantic, privacy & compatibility equivalence (countermetrics):**
- **Multicall parity & namespace disambiguation:** `binary_consolidation_tests` verifies real symlink `argv[0]` dispatch for legacy companion names (`fss-probe`, `fss-dashboard`, `fss-archive`) and proves zero namespace collision between unified `fss archive` (cloud/pack AEAD archive domain) and legacy `fss-archive` (local capture archive operator); `unified_cli_grammar_contract` (`6/6`), `doctor_cli_contract` (`4/4`), and `cli_argument_parsing` (`27/27`) pass unchanged.
- **Lossless decision preservation:** compact envelopes emit a verifiable `SemanticCompressionReceipt` (`fss.semantic_compression_receipt.v1`) and preserve 100% of protected high-loss worlds, contradictions, coverage gaps, active obligations, indeterminate effects, and safety warnings, with priced hydration handles (`fullCapsule`, `contractBasis`) and `--full` opt-out.
- **Visual hydration privacy (`INV-017`):** `compact_envelope_tests` proves H3 refuses fail-closed (`ERR-CAPABILITY-DENIED-001`) without `--allow-visual-hydration`, and with dual grants (`--allow-visual-hydration` + `CAP-AGENT-HYDRATE-H3-001`) decodes the returned `96x72` JPEG crop via `fss_codec_mjpeg::decode_luma_v1` with `max_masked_luma = 16 <= 28` (`0` bright magenta/white canary pixels leaked).
- **Schema & constitutional compliance:** `fss doctor --json --envelope` validates against `schemas/agent_response_envelope.v1.json` (`AOP-014`, `CAP-REPAIR-PREPARE-001`, `fss.doctor.v1`); all 4 constitutional checkers (`unsafe_prohibition_checker.py`, `semantic_plane_checker.py`, `schema_validate.py`, `dependency_constitution_checker.py`) pass with `0` errors; Clippy `-D warnings` passes on `fss-cli` (`--lib --bin fss --bin fss-mcp --test binary_consolidation_tests --test compact_envelope_tests`) and `fss-qual-sim --lib`.

**Retained artifacts:** `qualification-artifacts/reality-check-2026-12-12/rc-t15/summary_20261214T095424Z.json` and `rc_t15_20261214T095424Z.jsonl`.
