# Bounded Pure-Rust Encode & Rendition Kernels (`FSS-055`)

`crates/fss-codec-jpeg-encode/src/rendition.rs` (re-exported via `crates/fss-reference/src/encode_rendition.rs`) implements the pure-Rust (`#![forbid(unsafe_code)]`), deterministic, float-free encode and rendition pipeline for `FSS-055` (`fss-x4a.12.4`).

## Pure-Rust Rendition Pipeline

Every rendition executes strictly in first-party Rust with zero foreign codecs or external runtimes:

1. **INV-054 Pre-Encode Privacy Masking:** deterministic opaque fill over validated `PrivacyMaskRect` regions in source pixel coordinates BEFORE any spatial resampling or 8x8 JPEG DCT.
2. **Checked Integer ROI Crop:** validated `RenditionCropRect` extraction with checked arithmetic.
3. **Deterministic Q16 Bilinear Resize & Color Conversion:** reuses `crate::image_kernels::resize_bilinear_luma` (per-channel for RGB) and `crate::image_kernels::rgb_to_luma` (ITU-R BT.601 integer math, zero floats).
4. **Bounded Baseline JPEG Encoding (`fss-codec-jpeg-encode`):** invokes `encode_jpeg` with compile-time source-bound `encoder_identity()`, `EncodeLimits`, deterministic work-unit accounting (`ENCODE_WORK_MODEL`), and synchronous cancellation probe. Errors emit zero partial JPEG bytes.
5. **Optional Pure-Rust Decode Round-Trip Oracle (`fss-codec-mjpeg`):** decodes the emitted JPEG via `decode_luma` and reports integer luma MAE (milli-levels) and max absolute pixel error.
6. **Pressure-Aware Degradation (`FSS-121`):** `Rung3+` scales output resolution within owner `AnalysisPolicyFloor`; `Rung5..=Rung6` refuses optional `EvidenceThumbnail` / `HighDetailStill` while preserving `Incident` renditions.

## Honest Claim Boundaries & Non-Authority Locks

- `may_claim_source_evidence() == false` (`INV-010`: renditions are derived artifacts, never source custody).
- `grants_effect_authority() == false` and `certifies_physical_absence() == false`.
- `lossy_mask_boundary_certified() == false` (lossy baseline JPEG cannot guarantee exact post-decode mask-pixel preservation).
- `audio_off_verified() == true` (`INV-008`: audio attachment fails closed with `RenditionError::AudioProhibited`).

## Registered Digest Domains

- `SCHEMA-DOMAIN-ENCODE-RENDITION-POLICY-001` (`fss.encode_rendition_policy.v1`)
- `SCHEMA-DOMAIN-ENCODE-RENDITION-RECEIPT-001` (`fss.encode_rendition_receipt.v1`)
- `SCHEMA-DOMAIN-ENCODE-RENDITION-AUDIT-001` (`fss.encode_rendition_audit.v1`)

## Qualification & Reproduction

```bash
scripts/e2e/run.sh scripts/e2e/fss_055_encode_rendition.sh
```
