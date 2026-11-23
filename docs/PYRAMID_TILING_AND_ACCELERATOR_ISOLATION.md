# Shared Frame Pyramids, Cache-Shaped Tiling, and Isolated Accelerator Hosts (`DOC-054`)

## Scope and Architecture

`DOC-054` (`fss-x4a.5.54`) implements the CPU-first multiscale frame-pyramid sharing,
cache-shaped tiling/packed-layout planning, and isolated optional Apple/NVIDIA accelerator
host mediation layer in pure Rust (`#![forbid(unsafe_code)]`) inside
[`crates/fss-tensor/src/pyramid_accel.rs`](../crates/fss-tensor/src/pyramid_accel.rs).

It composes directly atop:
- **`FSS-058`** (`BufferAccountingLedger`): deterministic `BufferClass::PyramidLevel` byte accounting;
- **`FSS-119`** (`FrameLease`): immutable generation-leased decoded frames;
- **`FSS-120`** (`SourceToTensorPipeline`, `SourceToTensorLineageReceipt`): cryptographic hash-chained
  transform provenance, full scalar replay verification, and redaction-preserving spatial back-projection;
- **`DOC-039`** (`GenerationFencedCache`, `OperationCostVector`, `BenchmarkDistribution`): bounded
  generation-fenced derived caching, 15-dimension operation-cost witnesses, and raw latency distributions.

### 1. Immutable Generation-Leased Frame Pyramids & Privacy Noninterference

- `SharedFramePyramidStore` derives a multiscale pyramid **once** per exact `PyramidCacheKey`:
  `(source_derivative_digest, source_generation, transform_generation, numeric_policy_generation,
  numeric_policy_digest, privacy_scope_digest, geometry_digest)`.
- Distinct consumers (detector, tracker, segmenter, VLM cropper) sharing the same key receive
  zero-copy read-only `PyramidLevelView` handles sharing the exact `StorageId` with `0` redundant
  resize/normalize work units and `0` additional backing bytes.
- `PyramidLevelView::sub_roi_view` constructs checked, non-contiguous strided ROI slices without
  copying backing bytes and revalidates both `current_generation` and `consumer_privacy_scope_digest`
  on every sample read and coordinate back-projection.
- **Privacy noninterference:** `PrivacyViewScope` binds `privacy_policy_digest`, `compartment_id`,
  and ordered `PyramidRedactionMask` rectangles into the cache key. A consumer under a different
  privacy scope never hits another compartment's cached pyramid and is refused fail-closed on cross-read.
- **`INV-010` separation:** `SharedFramePyramid::may_claim_source_evidence() == false` and
  `SharedFramePyramidStore::may_claim_canonical_truth() == false`.

### 2. Cache-Shaped Tiling & Packed Layouts Behind Scalar Truth

- `CacheTilePlan::derive` computes cache-shaped `(mc, kc, nc)` tile blocks and packed column-panel
  strides deterministically from registered `HardwareProfileFact` facts (`l1d_bytes`, `l2_bytes`,
  `cache_line_bytes`, `simd_lanes`), validating worst-case scratch memory BEFORE any allocation.
- Pure-Rust scalar reference kernels (`scalar_matmul_f32`, `scalar_quantized_matmul_i8`,
  `scalar_bilinear_resize_normalize_rgb`) remain the canonical correctness oracle.
- Safe pure-Rust tiled/packed kernels (`tiled_packed_matmul_f32`, `tiled_packed_quantized_matmul_i8`,
  `tiled_bilinear_resize_normalize_rgb`) preserve exact increasing-`k` per-cell reduction order
  (and `i64` quantized dot-product equivalence), avoid synthetic padding multiplications on uneven
  tails (preserving NaN/Inf edge behavior), and pass `evaluate_differential_candidate`.
- Any candidate exceeding `FloatNumericTolerance` or altering `compute_decision_digest` is rejected
  and retained as an immutable `InactiveCandidateNegativeEvidence` (`active == false`, `promoted == false`).

### 3. Isolated Optional Apple/NVIDIA Accelerator Hosts & `ModelExecutionReceipt`

- `AcceleratorHostIsolationContract::strict()` fails closed if a host claims secrets, vendor
  accounts, canonical storage mutation, effect authority, runtime weight downloads, foreign
  production runtimes, mutable non-ATP inputs, or non-independent CPU correctness.
- `IsolatedAcceleratorMediator::execute` enforces explicit `AcceleratorHostDispatchCx` (`Cx`),
  immutable `AtpImmutableObjectRef` inputs, bounded queues/memory/deadlines, thermal-pressure
  downgrade (`ThermalPressureState`), and cooperative cancellation drain with zero partial tensors.
- Faults (`Unavailable`, `IncompatibleHardware`, `Oom`, `HangTimeout`, `HostCrash`, `QueueFull`,
  `ThermalPressure`) explicitly route to CPU scalar truth (or `ExecutionRoute::DegradedExplicitly`
  when fallback is disabled). Trust breaches (`GenerationMismatch`, `NonFiniteOutput`,
  `OutputOverBudget`, `NumericOrDecisionDivergence`, `ForeignRuntimeDetected`) quarantine the host,
  record `InactiveCandidateNegativeEvidence`, and serve CPU scalar truth.
- Every execution seals a tamper-evident `ModelExecutionReceipt` whose `to_schema_json()` output
  conforms strictly to `schemas/model_execution_receipt.v1.json`.

## Verification

- Direct library + contract suite:
  `cargo test --locked --offline -p fss-tensor --lib --test doc_054_pyramid_tile_accel_contract -- --nocapture`
- Strict lint gate:
  `cargo clippy --locked --offline -p fss-tensor --lib --test doc_054_pyramid_tile_accel_contract --no-deps -- -D warnings`
- E2E wrapper:
  `scripts/e2e/doc_054_pyramid_tile_accel.sh`

## Honest Claim Boundary (No-Claim)

This slice proves pure-Rust shared frame pyramids, privacy noninterference, cache-shaped tiling,
packed F32/INT8 and tiled bilinear differential parity against scalar oracles, isolated Apple/NVIDIA
accelerator host mediation, schema-aligned `ModelExecutionReceipt` sealing, quarantine, negative
evidence, and CPU timing distributions in `fss-tensor`. It does **not** invoke physical Metal or
CUDA GPU drivers, measure physical hardware energy rails, or substitute for host-specific
`QL-MODEL-001` hardware qualification runs.
