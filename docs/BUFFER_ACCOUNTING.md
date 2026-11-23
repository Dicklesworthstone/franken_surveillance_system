# Decoded-frame and tensor buffer accounting (`FSS-058`)

This document describes the deterministic pure-Rust decoded-frame and tensor buffer accounting
contract implemented for **FSS-058** (`fss-x4a.12.7`) in `fss_tensor::accounting`
(`crates/fss-tensor/src/accounting.rs`) and verified in
`crates/fss-tensor/tests/buffer_accounting_contract.rs`.

## No-Claim boundary

Passing `FSS-058` unit and integration contract tests verifies deterministic reference accounting
over explicit byte reservations, `Tensor` allocations, `DecodedFrameLineage` (`FSS-054`) commits,
shared-storage refcounting, pressure bands, and quiescence closure. It does **not** certify:

- Operating-system RSS, virtual memory, or allocator fragmentation bounds;
- Hardware accelerator / GPU memory accounting;
- Live camera throughput or aggregate `GATE-040` / `TEST-MEDIA-MALFORMED-001` release authority.

## Core invariants

1. **Pre-allocation admission & zero-leak rollback:** Every buffer reservation checks global,
   per-class (`BufferClass`), and per-owner (`BufferOwnerId`) byte and slot ceilings using checked
   arithmetic before concrete memory is allocated. `allocate_tensor_zeros` atomically rolls back
   the reservation if underlying tensor allocation fails.
2. **Exact integer basis-point pressure propagation:** Pool utilization is computed in integer
   basis points (`0..=10_000`, zero floats) and mapped monotonically to `BufferPressureBand`
   (`Nominal`, `Elevated`, `High`, `Critical`) for downstream pressure degradation (`FSS-121`).
3. **Shared-storage deduplication:** Views sharing an immutable backing `StorageId` within the same
   generation increment the backing refcount without double-charging global bytes; backing bytes
   are reclaimed only when the final view releases. Cross-generation or mismatched-size sharing
   fails closed (`GenerationMismatch` / `StorageSizeMismatch`).
4. **Idempotency, authority, generation fencing, and quiescence:** Reservations are idempotent per
   `(owner, generation, idempotency_key)` and fail closed with `IdempotencyConflict` on parameter
   drift. Every mutation requires explicit authorization, non-laboratory SHA-256 lineage digests,
   and pre-/post-operation generation checks. `close()` refuses with `LeakedAllocationsOnClose`
   whenever any live buffer remains unreleased.
5. **INV-010:** Every `AllocationReceipt` and `BufferAccountingReceipt` enforces
   `may_claim_source_evidence() == false` and emits domain-separated SHA-256 digests and
   secret-free JSONL records (`fss.buffer_accounting_snapshot.v1`).

## Focused verification

```sh
cargo test --locked --offline -p fss-tensor --lib accounting::
cargo test --locked --offline -p fss-tensor --test buffer_accounting_contract -- --nocapture
bash scripts/e2e/fss_058_buffer_accounting.sh --list
```
