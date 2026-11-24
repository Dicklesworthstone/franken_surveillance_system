# Perception Held-Out Evaluation Harness (`fss-x4a.15.5`)

## Overview

`crates/fss-model-ir/src/perception_eval_harness.rs` implements the pure-Rust (`#![forbid(unsafe_code)]`, zero foreign runtime) held-out evaluation harness for the `WP-090` perception cascade. It enforces strict dataset split hygiene, pre-registered thresholds, slice-stratified reporting across all 9 canonical security and benign-exposure regimes, calibration metrics, cheap-stage miss accounting, and `COST-ANALYZE-001` resource accounting.

## Key Invariants Enforced

1. **Zero Split Leakage (`Dev`/`Calibration` vs `HeldOutSealed`):** Refuses any non-`HeldOutSealed` observation and rejects any `clip_id`, `session_id`, or `scene_signature_digest` overlap with registered `Dev`/`Calibration` provenance (`SplitLeakageDetected`).
2. **Pre-Registered Frozen Thresholds & `MODEL-INV-006` Score-Space Pinning:** Refuses any campaign whose decision threshold was not frozen before held-out execution (`ThresholdNotPreRegistered`), any floating `"latest"` generation, or any clip whose `score_space_digest` disagrees with the pinned campaign space.
3. **All 9 Canonical Slices Retained Separately (`RISK-004`, `RISK-007`):** Daylight threats, night/IR threats, adverse weather threats, tiny/distant/crawling covert threats, benign wildlife (raccoon/deer), spider-web near-IR lens, foliage/shadow/wind, adversarial display/print replay, and occluded/tampered degraded cameras.
4. **Exact Deterministic Metrics & Honest Abstention:** Computes conservative tie-broken stepwise AUPRC, recall + Wilson 95% LCB, false alerts per property-day over explicit benign exposure seconds + Wilson 95% UCB, 10-bin ECE & Brier score, cheap-stage missed threat counts (`RISK-007`), and `COST-ANALYZE-001` work/model-call totals (`RISK-008`). Physically unobservable clips are checked for honest `NotObservable` abstention (`degraded_false_certainty_count`).
5. **Advisory Non-Authority Boundary:** Locks `grants_effect_authority == false`, `authorizes_deployment_promotion == false`, `certifies_untested_world_generalization == false`, `may_claim_source_evidence == false`, and `production_pure_rust_only == true`.

## Registered Digest Domains

- `SCHEMA-DOMAIN-PERCEPTION-EVAL-POLICY-001` (`fss.perception_eval_policy.v1`)
- `SCHEMA-DOMAIN-PERCEPTION-EVAL-REPORT-001` (`fss.perception_eval_report.v1`)
- `SCHEMA-DOMAIN-PERCEPTION-EVAL-AUDIT-001` (`fss.perception_eval_audit.v1`)

## Reproducible E2E Command

```bash
FSS_E2E_CARGO_JOBS=1 scripts/e2e/run.sh scripts/e2e/fss_080_perception_eval_harness.sh
```
