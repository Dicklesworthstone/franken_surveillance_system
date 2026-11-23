# Bounded pure-Rust scalar decode engine (`FSS-054`)

This document specifies the bounded, generation-leased pure-Rust scalar decode engine contract
implemented for **FSS-054** (`fss-x4a.12.3`) across:

- `crates/fss-core/src/media_kernel.rs`: shared contract layer extending `FSS-052`
  (`MediaKernelId`, `MediaKernelContract`) with `DecodeEngineState`, `DecodeOutcomeKind`,
  `DecodeRecoveryGuidance`, `DecodeEngineError`, `DecodeSourceSpan`, `DecodeGenerationLease`,
  `DecodeWorkBudget`, `DecodedFrameLineage` (`fss.decoded_frame_lineage.v1`), and
  `DecodeDrainReceipt` (`fss.decode_drain_receipt.v1`).
- `crates/fss-codec-h264/src/engine.rs`: `BoundedH264Engine` (`fss-codec-h264:scalar-ref:v1`)
  wrapping the pure-Rust H.264 scalar reference decoder (`Constrained Baseline`, `Main`, `High`,
  progressive 8-bit 4:2:0).
- `crates/fss-codec-h265/src/engine.rs`: `BoundedH265Engine`
  (`fss-codec-h265:scalar-ref:v1-untiled` / `fss-codec-h265:scalar-ref:v2-tiled`) wrapping the
  pure-Rust H.265/HEVC Main-profile scalar reference decoder (8-bit 4:2:0).
- `crates/fss-codec-mjpeg`: existing bounded baseline/progressive JPEG/MJPEG scalar reference
  decoder (`DecodeLimits`, `DecodeBudget`, `DecodeReceipt`, cancellation probe).

## No-Claim boundary

Passing `FSS-054` unit, differential-oracle, fault, cancellation, stale-generation, budget, and
quarantine contracts verifies pure-Rust scalar reference decode semantics over checked-in bitstreams
and offline FFmpeg oracle digests (never invoking FFmpeg at runtime). It does **not** certify:

- Live camera connectivity, hardware acceleration, or SIMD optimization equivalence;
- Audio decoding, interlaced/10-bit/4:4:4 profiles outside the documented scalar tool sets;
- Coverage completeness, archive retrievability, or aggregate `GATE-040` /
  `TEST-MEDIA-MALFORMED-001` release authority.

## Core invariants

1. **Contract-bound ceilings (`FSS-052` agreement):** `BoundedH264Engine` and `BoundedH265Engine`
   validate limits and leases against `H264_CONTRACT` / `H265_CONTRACT` (`MAX_CODED_AXIS`,
   `MAX_ENCODED_BYTES`, `max_pictures`) before allocating decoder state.
2. **Explicit authority & generation fencing:** Construction, every bounded NAL unit, and `finish()`
   require explicit authorization and pre-/post-unit `DecodeGenerationLease::revalidate` checks
   (`DecodeEngineError::StaleGeneration`).
3. **Deterministic work & output budgets + cooperative cancellation:** `DecodeWorkBudget` charges
   checked deterministic work units and checks caller cancellation between bounded NAL units.
   `decode_annex_b_bounded` preserves all verified frames emitted prior to cancellation or typed
   refusal, and `drain_cancelled()` emits a verifiable `DecodeDrainReceipt`.
4. **Source-span binding & laboratory quarantine:** Every `DecodeSourceSpan` requires a non-zero,
   non-laboratory SHA-256 source digest and strictly positive byte span
   (`DecodeEngineError::LaboratoryDigestRefused` / `InvalidSourceSpan`).
5. **Non-collapsed outcomes, quarantine, and INV-010:** Success, expected error, cancellation,
   quarantine, stale generation, budget exhaustion, authority refusal, and indeterminate state are
   distinct typed states paired with `DecodeRecoveryGuidance`. Every `DecodedFrameLineage` and
   `DecodeDrainReceipt` enforces `may_claim_source_evidence() == false` (INV-010).

## Focused verification

```sh
cargo test --locked --offline -p fss-core --lib media_kernel::
cargo test --locked --offline -p fss-codec-h264 --test bounded_decode_engine_contract -- --nocapture
cargo test --locked --offline -p fss-codec-h265 --test bounded_decode_engine_contract -- --nocapture
bash scripts/e2e/fss_054_bounded_decode_engine.sh --list
```
