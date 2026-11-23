# Source-to-Tensor Span and Transform Lineage (`FSS-120`)

## Purpose

`crates/fss-tensor/src/lineage.rs` implements `FSS-120` (`fss-x4a.12.19`): a deterministic,
pure-Rust (`#![forbid(unsafe_code)]`) source-to-tensor transform pipeline, hash-chained
cryptographic lineage receipt (`SourceToTensorLineageReceipt`), inverse coordinate back-projector,
and full scalar replay verifier built directly atop `FSS-054` (`DecodedFrameLineage`), `FSS-058`
(`BufferAccountingLedger`), `FSS-119` (`FrameLease`), and `FSS-138` (`tensor_canonical_digest`).

## Core Contract

- **Deterministic Scalar Transform Ops (`TransformOp`):** `ExtractLumaPlane`, `ExtractRgbPlane`
  (exact integer BT.601 limited-range YUV -> RGB8), `Crop`, `RedactMask` (explicit privacy mask
  provenance + policy ID), `ResizeNearest`, `NormalizeToF32` (rational scale/offset with canonical
  `+0.0f32`), and `HwcToChw`. Every step enforces checked bounds, explicit generation revalidation,
  cooperative cancellation checkpoints, and a bounded pixel-operation `work_budget`.
- **Hash-Chained Step Provenance:** Each step emits a `TransformStepReceipt` chaining
  `previous_chain_digest` (`DecodedFrameLineage::receipt_digest()` at step 0), input/output
  canonical `FSS-138` SHA-256 digests, active source pixel ROI, and work units into a sealed
  `SourceToTensorLineageReceipt` (`fss.source_to_tensor_lineage.v1`).
- **Full Replay Verification (`verify_against_lease_and_tensor`):** Re-verifies authority,
  generation pinning, non-laboratory digests, `FrameSlotId`/`StorageId`/`DecodedFrameLineage`
  equality, hash-chain integrity, AND replays the entire transform pipeline directly from the
  immutable `FrameLease` to prove bit-exact equality against the candidate `Tensor`.
- **Inverse Coordinate Back-Projection & Redaction Transparency:** `backproject_tensor_point`
  maps any final tensor spatial coordinate `(tx, ty)` back to its exact `SourcePixelRect` in the
  original decoded frame and reports `intersects_redaction` / `covering_redaction_count`.
- **Atomic `FSS-058` Accounting & `INV-010`:** `execute_accounted` reserves and commits output
  tensor storage in `BufferAccountingLedger` bound to `receipt.receipt_digest()` with zero-leak
  rollback on refusal; `may_claim_source_evidence()` is unconditionally `false`.

## Verification

- Unit + integration contract suite:
  `RUSTUP_TOOLCHAIN=nightly-2026-08-31 RCH_REQUIRE_REMOTE=1 rch exec -- cargo test -j 1 --locked --offline -p fss-tensor --lib --test source_to_tensor_lineage_contract -- --nocapture`
- Structured E2E wrapper: `scripts/e2e/fss_120_source_to_tensor_lineage.sh` (`--list` supported).

## No-Claim Boundary

This module and its tests prove pure-Rust deterministic scalar source-to-tensor span/transform
lineage, forgery detection, and `FSS-058` accounting binding in `fss-tensor`. They do **not**
verify SIMD/GPU transform kernels (`FSS-123`), model inference outputs, standalone bash wrapper
execution under `lib.sh`, or `GATE-040` / `WP-060` integrated qualification authority.
