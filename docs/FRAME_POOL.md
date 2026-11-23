# Generation-Leased Immutable Frame Pools (`FSS-119`)

## Purpose

`crates/fss-tensor/src/frame_pool.rs` implements `FSS-119` (`fss-x4a.12.18`): deterministic,
pure-Rust (`#![forbid(unsafe_code)]`), generation-leased immutable frame pools built directly atop
`FSS-058` buffer accounting (`fss_tensor::accounting::BufferAccountingLedger`), `FSS-054` scalar
decode lineage (`fss_core::media_kernel::DecodedFrameLineage`), and `TensorStorage` / `TensorView`.

## Core Contract

- **Checked Pixel Geometry:** `PixelLayout` (`I420`, `Nv12`, `Rgb8`, `Rgba8`, `Gray8`) enforces
  positive bounds (`<= 8192x8192`, even dimensions for 4:2:0 chroma subsampling, total payload
  `<= MAX_STORAGE_BYTES`) using checked arithmetic and produces exact `FramePlaneDescriptor` byte
  ranges.
- **Prepare -> Revalidate -> Commit Publication:** `GenerationFramePool::publish_frame` validates
  authority, pre-check generation, cancellation, layout geometry, non-laboratory source/pixel
  digests, and exact cryptographic SHA-256 equality against `DecodedFrameLineage::pixel_sha256`. It
  reserves budget in the embedded `FSS-058` ledger prior to allocating immutable `Arc<TensorStorage>`
  and revalidates generation/cancellation before committing.
- **Zero-Copy Multi-Consumer Leases:** `acquire_lease` returns an immutable `FrameLease` sharing
  the exact `StorageId` with `0` net pool bytes charged in `BufferAccountingLedger` while enforcing
  consumer slot quotas and per-slot lease ceilings. Every `as_bytes`, `plane_bytes`,
  `as_u8_tensor_view`, and `as_luma_tensor` read revalidates `current_generation == leased_generation`.
- **Non-Renumbered Tombstoning & Deferred Reclamation:** `FrameSlotId` is monotonic and never
  renumbered. Calling `retire_slot` while consumer leases are live transitions the slot to
  `Retiring` (refusing new leases) and automatically reclaims and permanently tombstones the slot
  once the final lease is released.
- **Explicit Lifecycle & Quiescence Proofs:** `Active`, `Draining`, `Cancelled`, `Closed`,
  `Indeterminate`, and `Quarantined` remain type-distinct; `close()` fails with
  `ActiveResourcesOnClose` if any slot or lease remains live and closes the embedded accounting
  ledger to prove zero byte leaks.
- **INV-010 Separation:** `FrameSlotReceipt`, `FrameLease`, and `FramePoolReceipt` expose
  `may_claim_source_evidence() == false`; derived decoded frames never claim source custody.

## Verification

- Unit + integration contract suite:
  `RUSTUP_TOOLCHAIN=nightly-2026-08-31 RCH_REQUIRE_REMOTE=1 rch exec -- cargo test -j 1 --locked --offline -p fss-tensor --lib --test frame_pool_contract -- --nocapture`
- Structured E2E wrapper: `scripts/e2e/fss_119_frame_pool.sh` (`--list` supported).

## No-Claim Boundary

This module and its tests verify deterministic pure-Rust reference frame pool semantics, zero-copy
`TensorStorage` sharing, generation fencing, tombstoning, and `FSS-058` accounting closure in
`fss-tensor`. They do **not** benchmark OS/DMA/GPU buffer sharing, live camera throughput, or
certify `GATE-040` / `WP-060` integrated qualification authority.
