# Decode and Timestamp Differential Oracle (`FSS-060`)

## Purpose

`crates/fss-codec-h264/src/oracle.rs` and `crates/fss-codec-h265/src/oracle.rs` implement
`FSS-060` (`fss-x4a.12.9`): pure-Rust (`#![forbid(unsafe_code)]`) decode and RTP/RTCP timestamp
differential oracles comparing `BoundedH264Engine` and `BoundedH265Engine` (`FSS-054`) plus
`fss-packet` timing (`ReorderedRtpClock`, `SenderReportClock`) against committed sealed offline
FFmpeg `.sha256` oracle manifests.

## Core Contract

- **Sealed Offline Oracle Manifests:** `OracleManifest::parse` / `H265OracleManifest::parse`
  strictly validate pinned `# <fixture>; oracle: <ffmpeg version>` provenance headers, contiguous
  `0..N` output indices, non-zero I420 byte lengths, 64-char lowercase hex SHA-256 digests, and
  optional expected 90 kHz presentation ticks, computing a canonical SHA-256 manifest digest.
- **Four-Way Differential Taxonomy:** `Agree`, `Diverged` (localized by `DivergenceKind`, first
  `frame_index`, and secret-free detail), `ErrorOnly` (expected refusal verified with stable error
  code), and `Unexercised` (explicitly preserved exclusions). Refusals, divergences, and excluded
  cases are never flattened into pass.
- **Decode + Timestamp Joint Verification:** Compares display-order frame counts, byte lengths,
  and bit-exact I420 SHA-256 digests while simultaneously validating B-frame reorder closure and
  32-bit 90 kHz RTP wrap-around via `ReorderedRtpClock` + conservative `SenderReportClock` drift
  bounds (H.264) and wrap-safe 90 kHz display-order cadence + immutable `v1-untiled`/`v2-tiled`
  generation pinning (H.265).
- **Control-Plane Safety & `INV-010`:** Enforces explicit authorization, generation-lease fencing,
  work/picture budgets, cooperative cancellation, laboratory-digest refusal, indeterminate fencing,
  permanent fail-closed quarantine, and `may_claim_source_evidence() == false` canonical JSONL
  receipts.

## Verification

- H.264 oracle suite:
  `RUSTUP_TOOLCHAIN=nightly-2026-08-31 RCH_REQUIRE_REMOTE=1 rch exec -- cargo test -j 1 --locked --offline -p fss-codec-h264 --lib oracle:: --test decode_timestamp_differential_oracle -- --nocapture`
- H.265 oracle suite:
  `RUSTUP_TOOLCHAIN=nightly-2026-08-31 RCH_REQUIRE_REMOTE=1 rch exec -- cargo test -j 1 --locked --offline -p fss-codec-h265 --lib oracle:: --test decode_timestamp_differential_oracle -- --nocapture`
- Structured E2E wrapper: `scripts/e2e/fss_060_decode_timestamp_oracle.sh` (`--list` supported).

## No-Claim Boundary

These modules and suites verify deterministic pure-Rust decode and RTP/RTCP timestamp differential
comparison against committed sealed offline FFmpeg `.sha256` manifests. They do **not** invoke live
FFmpeg/ffprobe at runtime, test real camera RTP capture streams, verify standalone bash wrapper
execution under `lib.sh`, or certify `GATE-040` / `WP-060` integrated qualification authority.
