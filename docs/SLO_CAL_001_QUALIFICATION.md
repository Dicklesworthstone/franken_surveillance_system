# SLO-CAL-001 Qualification & GATE-070 Verifier (`fss-x4a.30.63`)

## Normative contract

- **SLO ID:** `SLO-CAL-001` (`registries/SLOS.md`)
- **Target:** `accepted certificate meets registered reprojection/time residual bounds`
- **Measurement surface:** `declared camera/session class; numbers set by gate fixture`
- **Owning gate:** `GATE-070` (`fss-x4a.2.8`) and `QL-RELEASE-001` (`fss-x4a.29.15`)
- **Owning cost row:** `COST-CALIBRATE-001` (`architecture/operation_cost_registry.toml`)

## Pure-Rust implementation

- Module: [`crates/fss-geometry/src/slo_cal_001.rs`](../crates/fss-geometry/src/slo_cal_001.rs) (zero external dependencies, `#![forbid(unsafe_code)]`)
- Contract test suite: [`crates/fss-geometry/tests/slo_cal_001_qualification_contract.rs`](../crates/fss-geometry/tests/slo_cal_001_qualification_contract.rs)
- E2E script: [`scripts/e2e/slo_cal_001_qualification.sh`](../scripts/e2e/slo_cal_001_qualification.sh)
- Lane wiring: [`scripts/lanes/geometry.sh`](../scripts/lanes/geometry.sh)

### Real solver coverage (27 deterministic trials, zero discarded)

1. **10 nominal spatial multi-camera bundle + held-out trials** (`bundle_adjust_anchored` + `BundleAdjustment::validity` + `BundleAdjustment::project_camera_uncertainty`), spanning cold/warm state, fixed pinhole, aspect-held focal refinement, two-term radial distortion (`k1`, `k2`), and surveyed control-point metric gauge.
2. **6 nominal temporal clock-alignment trials** (`temporal_alignment::scan_clock_offsets`), spanning distinct epochs (`0` up to `2^100` ns) and signed clock offsets, preserving complete surviving intervals and upper-bound full-interval reprojection residuals.
3. **11 mandatory fault / stale-generation / adversarial / cancellation / pressure trials:**
   - Spatial training RMS bound breach (`RejectedBoundBreach`)
   - Clean training fit with held-out landmark residual breach (`RejectedBoundBreach`)
   - Clock-offset residual breach (`RejectedBoundBreach`)
   - Static-feature clock ambiguity — refuses to collapse multiple surviving offsets into a winner (`RejectedBoundBreach`)
   - Post-solve camera movement / extrinsics generation bump (`RejectedStaleGeneration`)
   - Post-solve camera crop/zoom / intrinsics generation bump (`RejectedStaleGeneration`)
   - Collinear control points degenerate gauge (`RejectedSemanticFailure`)
   - Holdout landmark overlapping fitting landmark (`RejectedSemanticFailure`)
   - Non-finite pixel observation (`RejectedSemanticFailure`)
   - Cooperative cancellation via `WorkBudget` (`Cancelled`)
   - Tight `WorkBudget` resource exhaustion (`BudgetExhausted`)

### Statistical method & standalone `GATE-070` verifier

- **Denominator integrity:** every nominal trial (including injected failures or cancellations) stays in `nominal_total_trials`; failures are never dropped.
- **Statistics:** exact nearest-rank `p50`/`p95`/`p99`/`max` percentiles plus Wilson score 95% lower confidence bound (`z = 1.959963984540054`) on nominal acceptance and fault containment rates, plus `COST-CALIBRATE-001` work/iteration/model-call/privacy vector.
- **Standalone `verify_gate_070`:** independently recomputes all SHA-256 digests (`fixture_digest`, per-trial digests, `raw_trials_digest`, `statistics_digest`, `manifest_digest`) and all summary statistics from `raw_trials`, rejecting 13 classes of tampering, bound breaches, insufficient samples (`< 8`), false accepts, unclassified failures, missing fault regimes, expired validity windows, closure/generation drift, and unqualified scope overclaims.

## Honest claim boundary (No-Claim)

- Passing this reference fixture qualifies `SLO-CAL-001` **strictly as `qualified_scoped_fixture`** for the declared synthetic/reference multi-view and clock-alignment gate fixture in `fss-geometry`.
- It does **not** certify optical calibration accuracy on physical cameras, rolling-shutter hardware, or field environments. `registries/SLOS.md` intentionally retains `SLO-CAL-001` in status `target` until physical reference-camera corpus evidence is retained.
