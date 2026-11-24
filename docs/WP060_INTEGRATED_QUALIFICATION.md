# WP-060 Integrated Qualification and Retained Proof Bundle (`WPQ-060`)

- **Bead:** `fss-x4a.12.25` (`WPQ-060`)
- **Work Package:** `WP-060` — Pure-Rust Media and Live Plane
- **Target Gate & Families:** `GATE-040`, `QL-MEDIA-001`, `TEST-MEDIA-MALFORMED-001`
- **Governing Invariants:** `INV-003`, `INV-010`, `INV-032`, `INV-040`, `INV-041`, `INV-043`, `INV-049`
- **Formal Proofs Linked:** `FORMAL-004` (`Formal004StaleLeaseFence.lean`), `FORMAL-008` (`Formal008CancellationNoUncommittedPublish.lean`), `FORMAL-010` (`Formal010TimeUncertainty.lean`)
- **Synthesizer & Standalone Verifier:** `scripts/wp060_integrated_qualification.py`
- **Unit & Fault Suite:** `tests/test_wp060_integrated_qualification.py`
- **E2E Runner:** `scripts/e2e/wp060_integrated_qualification.sh`

## Scope and Claim Boundary

`WPQ-060` synthesizes and verifies the pure-Rust media and live plane vertical contract across all
24 closed child requirements, 8 `#![forbid(unsafe_code)]` workspace crate roots, 19 pure-Rust
production modules, live repository governance gates (`architecture_registry_consistency.py`,
`lab_oracle_absence.py`, `foreign_model_runtime_absence.py`), and a deterministic vertical
media-to-live-and-tensor oracle with 12 fail-closed fault modes.

**Honest claim ceiling (`pure_rust_media_and_live_plane_vertical_reference_proof_only`):**

- Proves deterministic bounded parsers/codecs/containers, source custody, scalar/SIMD same-binary
  image transform parity, generation-leased immutable frame pools, source-to-tensor lineage,
  bounded live preview fan-out, monotonic pressure degradation, and clean cancellation drain.
- Does **not** claim physical LAN camera hardware codec soak (owned by `GATE-040` and lab hardware),
  unadmitted H.264 interlaced/B-slice or full HEVC pixel-decode profiles, or GPU/VAAPI hardware
  acceleration.

## Traced Child Contracts (24 / 24 Closed)

| Bead ID | Requirement | Contract Suite | E2E Entrypoint |
| --- | --- | --- | --- |
| `fss-x4a.12.1` | Pure-Rust media kernel contract family (`FSS-052`) | `crates/fss-reference/tests/media_kernel_contract_family.rs` | unit/contract |
| `fss-x4a.12.2` | Bounded pure-Rust media probe engine (`FSS-053`) | `crates/fss-container/tests/probe_malformed_gauntlet.rs` | unit/contract |
| `fss-x4a.12.3` | Bounded pure-Rust decode engine (`FSS-054`) | `crates/fss-codec-h264/tests/bounded_decode_engine_contract.rs` | `scripts/e2e/fss_054_bounded_decode_engine.sh` |
| `fss-x4a.12.4` | Bounded pure-Rust encode/rendition kernels (`FSS-055`) | `crates/fss-codec-jpeg-encode/tests/fss_055_encode_rendition.rs` | `scripts/e2e/fss_055_encode_rendition.sh` |
| `fss-x4a.12.5` | Keyframe-aware chunker (`FSS-056`) | `crates/fss-container/tests/keyframe_chunker_contract.rs` | `scripts/e2e/fss_056_keyframe_chunker.sh` |
| `fss-x4a.12.6` | Live preview bounded fan-out (`FSS-057`) | `crates/fss-reference/tests/fss_057_live_preview_fanout.rs` | `scripts/e2e/fss_057_live_preview_fanout.sh` |
| `fss-x4a.12.7` | Decoded-frame/tensor buffer accounting (`FSS-058`) | `crates/fss-tensor/tests/buffer_accounting_contract.rs` | `scripts/e2e/fss_058_buffer_accounting.sh` |
| `fss-x4a.12.8` | Malformed media gauntlet (`FSS-059`) | `crates/fss-codec-h264/tests/malformed_media_gauntlet.rs` | unit/contract |
| `fss-x4a.12.9` | Decode/timestamp differential oracle (`FSS-060`) | `crates/fss-codec-h264/tests/decode_timestamp_differential_oracle.rs` | `scripts/e2e/fss_060_decode_timestamp_oracle.sh` |
| `fss-x4a.12.10` | Safe Rust RTSP parser/session state machine (`FSS-111`) | `crates/fss-reference/tests/rtsp_authentication_contract.rs` | `scripts/e2e/cap_rtsp_parser.sh` |
| `fss-x4a.12.11` | RTP/RTCP continuity, jitter, loss, SR model (`FSS-112`) | `crates/fss-packet/tests/continuity_contract.rs` | `scripts/e2e/cap_ingest_rtp_continuity.sh` |
| `fss-x4a.12.12` | Bounded H.264 access-unit/SPS/PPS parser (`FSS-113`) | `crates/fss-packet/tests/avc_syntax_contract.rs` | `scripts/e2e/cap_fixtures_h264.sh` |
| `fss-x4a.12.13` | Bounded H.265 access-unit/VPS/SPS/PPS parser (`FSS-114`) | `crates/fss-packet/tests/hevc_assembly_contract.rs` | unit/contract |
| `fss-x4a.12.14` | Deterministic fMP4/CMAF writer and reader (`FSS-115`) | `crates/fss-container/tests/fmp4_cmaf_roundtrip_contract.rs` | `scripts/e2e/fss_115_fmp4_cmaf.sh` |
| `fss-x4a.12.15` | Canonical packet replay object format (`FSS-116`) | `crates/fss-reference/tests/rtpdump_replay_contract.rs` | `scripts/e2e/cap_ingest_rtpdump.sh` |
| `fss-x4a.12.16` | Safe JPEG/MJPEG reference decoder slice (`FSS-117`) | `crates/fss-codec-mjpeg/tests/bounded_mjpeg_vertical_slice_contract.rs` | `scripts/e2e/fss_117_mjpeg_reference_vertical_slice.sh` |
| `fss-x4a.12.17` | Sealed FFmpeg/ffprobe lab-only differential runner (`FSS-118`) | `tests/test_fss_118_lab_media_differential_runner.py` | `scripts/e2e/fss_118_lab_media_differential_runner.sh` |
| `fss-x4a.12.18` | Generation-leased immutable frame pools (`FSS-119`) | `crates/fss-tensor/tests/frame_pool_contract.rs` | `scripts/e2e/fss_119_frame_pool.sh` |
| `fss-x4a.12.19` | Source-to-tensor span/transform lineage (`FSS-120`) | `crates/fss-tensor/tests/source_to_tensor_lineage_contract.rs` | `scripts/e2e/fss_120_source_to_tensor_lineage.sh` |
| `fss-x4a.12.20` | Registered media pressure degradation ladder (`FSS-121`) | `crates/fss-core/tests/fss_121_media_pressure_ladder.rs` | `scripts/e2e/fss_121_media_pressure_ladder.sh` |
| `fss-x4a.12.21` | Scalar image resize/color/normalize kernels (`FSS-122`) | `crates/fss-reference/tests/image_kernels_family.rs` | unit/contract |
| `fss-x4a.12.22` | Safe SIMD image transforms with same-binary gates (`FSS-123`) | `crates/fss-reference/tests/image_kernels_simd_contract.rs` | `scripts/e2e/fss_123_image_kernels_simd.sh` |
| `fss-x4a.12.23` | First admitted H.264 profile decoder subset (`FSS-124`) | `crates/fss-codec-h264/tests/fss_124_h264_admitted_profile_subset.rs` | `scripts/e2e/fss_124_h264_admitted_profile_subset.sh` |
| `fss-x4a.12.24` | Malformed compressed-stream adversarial minimizer (`FSS-125`) | `crates/fss-codec-h264/tests/fss_125_adversarial_corpus_minimizer.rs` | `scripts/e2e/fss_125_malformed_corpus_minimizer.sh` |

## Replay and Verification

```bash
scripts/e2e/run.sh scripts/e2e/wp060_integrated_qualification.sh
python3 scripts/wp060_integrated_qualification.py run --bundle-dir /tmp/wp060-bundle --seed 20260831
python3 scripts/wp060_integrated_qualification.py verify-bundle --bundle-dir /tmp/wp060-bundle
```
