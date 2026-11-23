# Keyframe-aware streaming chunker (`FSS-056`)

This document describes the pure-Rust, bounded, generation-leased keyframe-aware streaming chunker
implemented for **FSS-056** (`fss-x4a.12.5`) in `fss_packet::chunker`
(`crates/fss-packet/src/chunker.rs`) and verified end-to-end against `fss-container` muxers and
demuxers in `crates/fss-container/tests/keyframe_chunker_contract.rs`.

**No-Claim boundary:** Passing `FSS-056` chunker unit and container-integration tests does not
certify live camera connectivity, hardware decoder conformance, coverage completeness, archive
retrievability, or aggregate `GATE-040` / `TEST-MEDIA-MALFORMED-001` release authority.

## Architecture and invariants

- **Zero external dependencies, `#![forbid(unsafe_code)]`:** Lives in dependency-free `fss-packet`
  so `fss-container`, `fss-reference`, and downstream live preview fan-out (`FSS-057`) consume one
  canonical chunking state machine without circular dependencies or ambient I/O.
- **Keyframe-only cuts:** Chunks open exclusively on verified random-access keyframes:
  - **AVC (`AvcKeyframeChunker`):** IDR picture (`identity().idr_pic_id().is_some()`), exact
    pinned SPS/PPS bytes, progressive (`frame_mbs_only`), verified first macroblock and boundary.
  - **HEVC (`HevcKeyframeChunker`):** Closed-GOP IDR (`nal_type` 19 or 20), exact pinned VPS/SPS/PPS
    and `pps_id`, layer 0 within temporal-layer ceiling, progressive frame-only constraints;
    open-GOP CRA/BLA and leading RASL/RADL fail closed with `ChunkerError::UnsupportedFormat`.
- **Target-duration coalescing & hard GOP ceilings:** Short contiguous GOPs coalesce until
  `target_duration_ticks` is reached or the next GOP would exceed hard ceilings
  (`max_duration_ticks`, `max_samples_per_chunk`, `max_bytes_per_chunk`, `max_nals_per_chunk`,
  `max_source_spans_per_chunk`). An oversized GOP fails closed with
  `ChunkerError::GopBudgetExceeded` instead of cutting mid-GOP onto a non-keyframe.
- **No silent dropping or gap erasure:**
  - Leading non-keyframe pictures before random-access lock either refuse
    (`LeadingNonKeyframePolicy::Refuse`) or emit a canonical `PreKeyframeOmissionReceipt`
    (`LeadingNonKeyframePolicy::ExplicitOmissionReceipt`).
  - Explicit decode-timeline gaps at a keyframe force a cut and record `timeline_gap: Option<Range<u64>>`
    on the following chunk; mid-GOP gaps refuse with `ChunkerError::TimelineGapMidGop`.
- **Generation leases, cancellation, quarantine, and INV-010:**
  - `ChunkerGenerationLease` checks caller generation before and after every `push`/`flush`
    (`ChunkerError::StaleGeneration`).
  - Cooperative cancellation transitions to `ChunkerState::Cancelled` and preserves buffered partial
    pictures for explicit recovery via `drain_cancelled()` (`CancelledDrainReceipt`).
  - `quarantine()` permanently closes the instance fail-closed (`ChunkerError::Quarantined`).
  - Every `KeyframeChunk` and `KeyframeChunkReceipt` exposes `may_claim_source_evidence() == false`
    (INV-010) and emits deterministic domain-separated SHA-256 receipts (`fss.keyframe_chunk_receipt.v1`)
    plus secret-free JSON-lines logs (`to_jsonl_line`).

## Focused verification

```sh
cargo test --locked --offline -p fss-packet --lib chunker::
cargo test --locked --offline -p fss-container --test keyframe_chunker_contract
bash scripts/e2e/fss_056_keyframe_chunker.sh --list
```
