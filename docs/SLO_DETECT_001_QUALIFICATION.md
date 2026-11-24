# SLO-DETECT-001 Qualification Contract (`fss-x4a.30.59`)

## Normative Target (`registries/SLOS.md`)

- **SLO ID:** `SLO-DETECT-001`
- **Target:** `p95 first event hypothesis <= 1.5 s after first observable threat evidence`
- **Measurement Surface:** `"edge-GPU reference profile and target camera count"`
- **Owning Gates:** `GATE-060` (`fss-x4a.2.7`) and `QL-RELEASE-001` (`fss-x4a.29.15`)
- **Primary Cost Rows:** `COST-ANALYZE-001`, `COST-DETECT-001`, `COST-TRACK-001`, `COST-EVENT-001`

## Real Pure-Rust Cascade Exercised

Every trial in `crates/fss-model-ir/src/slo_detect_001.rs` runs under `#![forbid(unsafe_code)]` with zero foreign runtimes and drives four real production modules end-to-end:

1. `DetectorSegmenterRunner` (`crates/fss-model-ir/src/detector_segmenter.rs`) bound to a validated `ModelIrGraph`: dense head decode, canonical NMS, and `INV-054` pre-emission spatial privacy mask suppression.
2. `TrackerCandidateRunner` (`crates/fss-model-ir/src/tracker_candidate.rs`): deterministic quarter-pixel motion-predicted two-stage IoU tracking pinned to the `MODEL-INV-006` score-space digest.
3. `OpenSetNoveltyEngine` (`crates/fss-model-ir/src/openset_novelty.rs`): generation-, property-, and privacy-TTL-scoped novelty routing with strict anti-threat-laundering locks (`threat_classification_permitted == false`, `grants_effect_authority == false`, `may_suppress_effect == false`).
4. `EventHypothesis::verify` (`crates/fss-core/src/event.rs`): canonical single-camera `EventState::Hypothesized` genesis event emission — never silently promoted to `Corroborated` without independent failure domains.

## Workload, Denominator, Statistics, and 12 Fault Regimes

- **Nominal denominator:** 60 uncensored trials (`20 cold` + `40 warm`) across an 8-camera target fan-out (`DEFAULT_TARGET_CAMERA_COUNT = 8`), producing exact nearest-rank `p50`/`p95`/`p99`, exact distribution-free binomial 95% UCB on `p95` (summed downward from `i = n` to prevent f64 underflow at large `n`), Wilson 95% LCB on pass rates, and a full 11-dimension `COST-ANALYZE-001` cost vector.
- **Mandatory 12 fault-conditioned and adversarial regimes:**
  1. `cold_cache_first_frame`
  2. `warm_steady_state_multi_cam`
  3. `media_pressure_rung3_mask_shed`
  4. `media_pressure_rung5_non_incident_abstain`
  5. `media_pressure_rung6_incident_protected`
  6. `upstream_coverage_loss_gap`
  7. `clock_skew_beyond_tolerance`
  8. `cross_generation_score_space_mismatch`
  9. `privacy_zone_masked_candidate`
  10. `adversarial_nan_tensor_quarantine`
  11. `crash_restart_checkpoint_parity`
  12. `single_sensor_cannot_corroborate`

## Honest Scope & No-Claim Boundaries

- On a CPU-only reference host, the harness seals status `qualified_cpu_reference_profile_only`.
- Physical edge-GPU hardware acceleration, vendor accelerator kernels, live physical camera RTSP/RTP capture/decode latency (`SLO-INGEST-001` / `SLO-LIVE-001`), and held-out open-world security quality/recall/false-alert bounds (`GATE-080`, `SLO-QUALITY-001`, `SLO-RECALL-001`, `SLO-FALSE-ALERT-001`) are explicitly excluded and NOT claimed.
- Standalone verifier `verify_gate_060_slo_detect_001` refuses 15 invalid/tampered/overclaimed manifest classes, including any global `Achieved` claim or any claim of physical edge-GPU qualification from a CPU-only run.

## Registered Digest Domains

- `SCHEMA-DOMAIN-SLO-DETECT-001-MANIFEST-001` (`fss.slo_detect_001_manifest.v1`)
- `SCHEMA-DOMAIN-GATE-060-SLO-DETECT-001-VERDICT-001` (`fss.gate_060_slo_detect_001_verdict.v1`)

## Reproducible Qualification Command

```bash
FSS_E2E_CARGO_JOBS=1 scripts/e2e/run.sh scripts/e2e/slo_detect_001_qualification.sh
```
