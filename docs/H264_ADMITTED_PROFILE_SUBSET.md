# First Admitted H.264 Profile Decoder Subset (`FSS-124`)

This document specifies the executable contract, honest capability matrix, refusal and source-preservation semantics, `FSS-121` pressure integration, and verification evidence for **`FSS-124` (`fss-x4a.12.23`)**.

## Owning implementation

- Crate: `crates/fss-codec-h264` (`#![forbid(unsafe_code)]`, Rust 2024, pure Rust, zero FFI, zero floats, zero ambient I/O).
- Modules:
  - [`crates/fss-codec-h264/src/admitted_subset.rs`](../crates/fss-codec-h264/src/admitted_subset.rs) — `AdmittedH264ProfileTier`, `H264SubsetToolPolicy`, `H264SubsetCapabilityMatrix`, `H264SubsetPolicy`, `H264SubsetInspector`, `AdmittedH264SubsetDecoder`, `H264SubsetReceipt`, `H264SubsetCheckpoint`, `H264SubsetDrainAudit`, and `reference_inspect_admitted_subset`.
  - [`crates/fss-codec-h264/src/engine.rs`](../crates/fss-codec-h264/src/engine.rs) — `BoundedH264Engine` (`FSS-054`).
  - [`crates/fss-codec-h264/src/decoder.rs`](../crates/fss-codec-h264/src/decoder.rs) — pure-Rust scalar H.264 decoder (`Decoder`).

## Honest capability matrix

| Dimension | Admitted (`FSS-124`) | Explicitly Refused (Never Approximated) |
| :--- | :--- | :--- |
| **Profiles (`profile_idc`)** | `66` (Constrained Baseline / Baseline), `77` (Main), `100` (High) — narrowed per active `AdmittedH264ProfileTier` | `44` (CAVLC 4:4:4), `83`/`86` (SVC), `88` (Extended), `110` (High 10), `118`/`128` (MVC), `122` (High 4:2:2), `244` (High 4:4:4 Predictive), and any profile above the configured tier |
| **Sample format** | Progressive 8-bit 4:2:0 (`chroma_format_idc == 1`, 8-bit luma/chroma) | 4:0:0, 4:2:2, 4:4:4, separate color planes, >8-bit sample depth |
| **Scan mode** | Progressive frames (`frame_mbs_only_flag == 1`) | Interlaced fields, PAFF, MBAFF (`frame_mbs_only_flag == 0`) |
| **Entropy & transforms** | CAVLC, CABAC (Main/High), 4x4 & 8x8 DCT (High), default/custom scaling lists (High) | Lossless transform bypass (`qpprime_y_zero_transform_bypass_flag == 1`), tools disallowed by narrowed tier |
| **Slice & ordering tools** | I, P, B slices; 1 slice group in raster order; POC types `0`, `1`, `2`; DPB reordering; weighted prediction; MMCO/long-term references | FMO (`num_slice_groups > 1`), ASO, data partitioning (NAL types `2..=4`), SP/SI switching slices |
| **Level & resource ceilings** | `level_idc <= policy.max_level_idc` and `DecoderLimits` within `H264_CONTRACT` | Any level, dimension, NAL length, slice count, reference count, or work budget exceeding hard policy bounds |

## Registered canonical digest domains

Registered in [`registries/DIGEST_DOMAINS.md`](../registries/DIGEST_DOMAINS.md):

1. `SCHEMA-DOMAIN-H264-SUBSET-POLICY-001` — `fss.h264_admitted_subset_policy.v1`
2. `SCHEMA-DOMAIN-H264-SUBSET-RECEIPT-001` — `fss.h264_admitted_subset_receipt.v1`
3. `SCHEMA-DOMAIN-H264-SUBSET-AUDIT-001` — `fss.h264_admitted_subset_audit.v1`

## Source-byte preservation, pressure degradation, and epistemic separation

- **Fail-closed pre-decode syntax gate:** `H264SubsetInspector` stages SPS/PPS/slice inspection transactionally before invoking `BoundedH264Engine`. Refused or malformed batches never mutate cached parameter sets or corrupt the decoder DPB.
- **Source custody preserved (`INV-003`, `INV-010`):** when `preserve_source_bytes_on_refusal == true`, an unadmitted profile, level, or tool emits `H264SubsetAdmissionOutcome::SourcePreservedUnsupportedSubset` with `source_bytes_preserved = true`, `KnowledgeState::NotObservable`, `ProvenanceClass::Derived`, `Completeness::NotObservable`, `may_claim_source_evidence = false`, `grants_effect_authority = false`, and `certifies_physical_absence = false`.
- **`FSS-121` pressure ladder (`INV-040`):** under `Rung5RejectNewOptionalWork` or `Rung6MarkObservabilityDegraded`, non-incident batches emit `SourcePreservedPressureDegraded` (`KnowledgeState::NotObservable`, `Completeness::Partial`) without silent drops, while `is_incident_critical == true` batches continue decoding within explicit budgets.
- **Laboratory isolation (`INV-032`):** `DigestAlgorithm::LabPlaceholder` is rejected on policy, authority, source span, and batch custody roots. Offline FFmpeg `.sha256` files are test-only reference digests; FFmpeg is never invoked at runtime or by tests.

## Verification

Run the end-to-end qualification script:

```sh
scripts/e2e/run.sh scripts/e2e/fss_124_h264_admitted_profile_subset.sh
```

## Explicit claim boundary (No-Claim)

This proof covers pure-Rust progressive 8-bit 4:2:0 H.264 Baseline, Main, and High profile subset decoding against frozen offline FFmpeg I420 SHA-256 fixtures and deterministic refusal, pressure, and fault campaigns. It does not claim interlaced, 10-bit, 4:2:2/4:4:4, FMO/ASO, live camera interoperability, or `GATE-040` / `GATE-050` release authority.
