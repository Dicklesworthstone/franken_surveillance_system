# `WPQ-130` Integrated Qualification & Retained Proof Bundle

- **Work package:** `WP-130` (`fss-x4a.19`) — Cross-camera association and fused sensor mesh
- **Qualification bead:** `fss-x4a.19.2` (`WPQ-130`)
- **Child requirement traced:** `fss-x4a.19.1` (closed & E2E-verified via `scripts/e2e/fss_099_cross_camera_association.sh`)
- **Integrated test suite:** `crates/fss-twin/tests/wpq_130_integrated_association.rs`
- **E2E entrypoint:** `scripts/e2e/wpq_130_integrated_qualification.sh`

## Vertical integration scope

Proves that the complete pure-Rust cross-camera association stack works coherently across
authority, privacy, calibration, geometry, timing, failure-domain, pressure, and recovery
boundaries:

- **Evaluated twin & metric-scale binding (`INV-016`, `INV-019`):** Imports a checksummed
  `FSSTWIN1` `PropertyTwin` with `ScaleEvidence::MeasuredAnchor` and verifies fail-closed refusal
  of relative-only twins for metric transit gating.
- **Coverage & calibration propagation (`INV-056`, `INV-064`, `RISK-024`):** Runs
  `build_coverage_map` + independent walkthrough `validate_coverage_map`, verifying that
  calibration-invalidated sensors are excluded identically in both the visibility map and
  `CrossCameraAssociator`, and that shared PoE/infrastructure failure domains are flagged rather
  than misreported as independent corroboration (`INV-013`).
- **K-best ambiguity & contradictions (`INV-069`):** Preserves exact top-K competing cross-camera
  hypotheses without greedy collapse and preserves explicit simultaneous-location and
  superluminal-transit contradictions.
- **Safety-critical fault families (11 verified):** `TIME-OPERATION-TOLERANCE-001` clock
  uncertainty overflow, incompatible `DeviceMonotonic` clock basis, `MODEL-INV-006` cross-generation
  feature-space mismatch, `INV-037`/`RISK-005` biometric re-ID refusal, `INV-054` privacy-zone
  refusal, `INV-032` laboratory-digest refusal, unauthorized/basis mismatch refusal, `FSS-121`
  `Rung5` non-incident shedding vs `Rung6` incident protection, order-independent idempotent replay
  vs conflict refusal, out-of-order sequence refusal, and bounded work-budget exhaustion.
- **Cancellation & crash/restart parity:** Proves `request_cancel -> drain_and_finalize` terminal
  cleanup, tamper/version/generation-fenced `CCAC` checkpoint recovery, and permutation-invariant
  receipt and drain-audit digest parity.

## Honest claim boundary

Certifies deterministic pure-Rust twin-bound cross-camera association over sealed reference
geometry and synthetic tracklet windows. Live physical multi-camera field evaluation and full
site-scale `TEST-ASSOCIATION-001` (`fss-x4a.28.15`) / `GATE-080` (`fss-x4a.2.9`) threat-gauntlet
qualification remain governed by their own downstream gates.
