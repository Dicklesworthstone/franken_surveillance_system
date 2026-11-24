# Geometry- and Time-Gated Cross-Camera Association (`fss-x4a.19.1`)

## Overview

`crates/fss-twin/src/cross_camera_association.rs` implements the pure-Rust (`#![forbid(unsafe_code)]`, zero foreign runtime) geometry- and time-gated cross-camera tracklet association vertical contract in `WP-130`.

## Key Invariants Enforced

1. **Conservative Capture/Transit Intervals (`TIME-OPERATION-TOLERANCE-001`):** Evaluates cross-camera feasibility over complete `[earliest, latest]` capture intervals widened only by declared camera clock-offset uncertainty. Any pair whose combined timing uncertainty exceeds `max_time_uncertainty_ns` is recorded as `IndeterminateTimeUncertainty` — never widened silently.
2. **Calibration & Metric Scale Gating (`INV-016`, `INV-056`):** Requires metric `ScaleEvidence` (`Estimated` or `MeasuredAnchor`; `Relative` fails closed) and `CalibrationDisposition::ValidUnderPolicy`. Invalidated or indeterminate cameras are excluded explicitly (`ExcludedCalibrationInvalid`).
3. **Exact K-Best Competing Hypotheses & Contradictions (`INV-069`):** Enumerates top-`K` vertex-disjoint cross-camera matchings with deterministic CGSE tie-breaking (`AmbiguousCompetingHypotheses` when top-2 fall within `ambiguity_margin_ppm`), preserving simultaneous-location and infeasible-transit-speed contradictions explicitly without greedy track merging.
4. **Failure-Domain & Feature-Space Honesty (`INV-013`, `INV-055`, `MODEL-INV-006`):** Refuses cross-generation appearance feature mixing fail-closed, tracks distinct camera failure domains bridged by every link, and emits zero raw appearance embeddings in receipts or logs.
5. **Anti-Biometric & Plane Separation Locks (`INV-037`, `RISK-005`):** Enforces `forbid_biometric_reid == true`, `establishes_biometric_identity == false`, `grants_effect_authority == false`, `may_claim_source_evidence == false`, `certifies_physical_absence == false`, `greedily_collapsed_alternatives == false`, and `production_pure_rust_only == true`.

## Registered Digest Domains

- `SCHEMA-DOMAIN-CROSS-CAMERA-ASSOC-POLICY-001` (`fss.cross_camera_assoc_policy.v1`)
- `SCHEMA-DOMAIN-CROSS-CAMERA-ASSOC-RECEIPT-001` (`fss.cross_camera_assoc_receipt.v1`)
- `SCHEMA-DOMAIN-CROSS-CAMERA-ASSOC-AUDIT-001` (`fss.cross_camera_assoc_audit.v1`)

## Reproducible E2E Command

```bash
FSS_E2E_CARGO_JOBS=1 scripts/e2e/run.sh scripts/e2e/fss_099_cross_camera_association.sh
```
