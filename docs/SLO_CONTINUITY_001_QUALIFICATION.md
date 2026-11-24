# SLO-CONTINUITY-001 Qualification & GATE-030 Verifier (`fss-x4a.30.64`)

## Normative contract

- **SLO ID:** `SLO-CONTINUITY-001` (`registries/SLOS.md`)
- **Target:** `≥ 99.9% qualified observation-window continuity for wired/reference sensors`
- **Measurement surface:** `excludes configured maintenance; battery/vendor sensors separately classified`
- **Owning gates:** `GATE-030` (`fss-x4a.2.4`) and `QL-RELEASE-001` (`fss-x4a.29.15`)
- **Owning cost row:** `COST-RTSP-001` (`architecture/operation_cost_registry.toml`)

## Pure-Rust implementation

- Module: [`crates/fss-graph-algorithms/src/slo_continuity_001.rs`](../crates/fss-graph-algorithms/src/slo_continuity_001.rs) (`#![forbid(unsafe_code)]`)
- Contract test suite: [`crates/fss-graph-algorithms/tests/slo_continuity_001_qualification_contract.rs`](../crates/fss-graph-algorithms/tests/slo_continuity_001_qualification_contract.rs)
- E2E script: [`scripts/e2e/slo_continuity_001_qualification.sh`](../scripts/e2e/slo_continuity_001_qualification.sh)

### Real coverage-timeline trials (19 trials, zero discarded)

1. **10 nominal wired/reference observation-window trials** (`analyse_coverage_timeline` running `ALG-BRIDGE-001` over exact certain-boundary segments from 1 h to 24 h, overlapping dual-camera handovers, bounded configured maintenance exclusions, including exact 99.9000% boundary verification via exact integer rational math `observed_ns * 1000 >= qualified_window_ns * 999`).
2. **9 mandatory fault / gap / separate-class / malformed / pressure trials:**
   - Unscheduled outage (99.75% < 99.9%) -> `RejectedContinuityBreach`.
   - Total blind zone (`ZoneState::NotObservable`) -> `RejectedContinuityBreach` (missing detection never becomes evidence of absence).
   - Exact 1-ns handover gap between two wired sensors -> caught to the nanosecond (`RejectedContinuityBreach`).
   - Battery-powered and vendor-cloud-relay sensors -> explicitly classified in `BatteryOrVendorCloud` separate slice, never merged into the wired/reference denominator.
   - Control-character sensor identity and abusive maintenance exclusion (> 5% cap) -> `RejectedSemanticFailure`.
   - Tight `GraphBudget` and fragmented segment count exceeding `MAX_TIMELINE_SEGMENTS` (256) -> `BudgetExhausted` fail-closed.

### Standalone `GATE-030` verifier

- Recomputes all SHA-256 digests (`fixture_digest`, per-trial digests, `raw_trials_digest`, `statistics_digest`, `manifest_digest`), exact rational continuity ratios, and Wilson 95% lower confidence bounds from `raw_trials`, rejecting 13 failure classes including target breaches, false accepts, insufficient samples, missing regimes, expiry, drift, and unqualified field-soak or global-achieved overclaims.

## Honest claim boundary (No-Claim)

- Passing this qualification certifies `SLO-CONTINUITY-001` strictly as `qualified_scoped_timeline_fixture` for deterministic certain-boundary coverage-timeline analysis in `fss-graph-algorithms`.
- It does **not** certify physical multi-day RTSP/ONVIF camera uptime over hardware soaks. `registries/SLOS.md` intentionally retains `SLO-CONTINUITY-001` in status `target` until physical hardware soak evidence is retained.
