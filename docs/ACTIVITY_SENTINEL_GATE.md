# Deterministic Activity and Sentinel Gate (`FSS-078`)

This document specifies the executable contract, dual-trigger recall-biased admission semantics, conservative budget fallback, `FSS-121` pressure integration, and verification evidence for **`FSS-078` (`fss-x4a.15.3`, `WP-090`)**.

## Owning implementation

- Crate: `crates/fss-twin` (`#![forbid(unsafe_code)]`, Rust 2024, pure Rust, zero floats, zero ambient I/O, zero wall clocks).
- Modules:
  - [`crates/fss-twin/src/activity_sentinel_gate.rs`](../crates/fss-twin/src/activity_sentinel_gate.rs) — `ActivitySentinelPolicy`, `ActivityGateAuthority`, `ActivitySentinelGate`, `ActivitySentinelDecision`, `ActivityGateCheckpoint`, `ActivityGateDrainAudit`, `GateAdmissionReason`, and `is_fixed_sentinel_ordinal`.
  - Composes [`crates/fss-twin/src/screening.rs`](../crates/fss-twin/src/screening.rs) (`ScreeningMonitor`, `ScreeningPolicy`) and [`crates/fss-twin/src/foreground.rs`](../crates/fss-twin/src/foreground.rs) (`BackgroundModel`, `ForegroundFrame`, `ForegroundPolicy`).
- Test & E2E suite:
  - [`crates/fss-twin/tests/fss_078_activity_sentinel_gate.rs`](../crates/fss-twin/tests/fss_078_activity_sentinel_gate.rs)
  - [`scripts/e2e/fss_078_activity_sentinel_gate.sh`](../scripts/e2e/fss_078_activity_sentinel_gate.sh)

## Dual-trigger recall-biased admission & explicit omission semantics

Every inspected privacy-masked luma frame emits an immutable, hash-chained `ActivitySentinelDecision` (`predecessor_decision_digest`) retaining **all simultaneous admission reasons** (`GateAdmissionReasons`):

1. **Always-on luma health sentinel (`HealthStateChanged`):** detects dark, saturated, low-texture, suspected freeze, sequence/receive gaps, reused exposure, wide capture intervals, mask changes, and missing foreground baselines.
2. **Foreground pixel-change gate + post-activity burst (`ForegroundActivity`, `PostActivityBurst`, `ActivityHoldWindow`):** compares masked permitted pixels against the frozen `BackgroundModel` envelope without online learning that could adapt away a stopped target.
3. **Dual non-suppressible sentinel floor (`FixedStrideSentinel`, `TimeIntervalSentinel`):** admits every `ordinal % sentinel_frame_stride == 0` (motion never shifts phase) AND whenever monotonic time since the last acknowledged analysis reaches `sentinel_interval_ns`. Quiet scenes and slow/low-contrast/camouflaged targets below foreground threshold are still periodically sampled (`RISK-007`, `OPEN-006`).
4. **Conservative budget fallback (`ComparisonBudgetFallback`):** if per-frame foreground comparison budget is exhausted, the gate **forces conservative cascade admission** rather than fabricating zero motion.
5. **Explicit omission, never absence (`INV-002`, `INV-010`, `INV-016`):** skipped frames emit `ActivityGateOutcome::ExplicitSkipOmission` or `PressureShedBurstOmission` with `KnowledgeState::NotObservable`, `Completeness::Partial`, `may_claim_source_evidence == false`, `grants_effect_authority == false`, and `certifies_scene_absence == false`.
6. **`FSS-121` pressure integration (`INV-040`):** at `Rung5RejectNewOptionalWork` or `Rung6MarkObservabilityDegraded`, non-incident frames whose sole reasons are optional post-activity burst/hold tails shed explicitly while protecting `FixedStrideSentinel`, `TimeIntervalSentinel`, `ForegroundActivity`, `HealthStateChanged`, `OwnerRequiredFloor`, `IncidentCritical`, and `ComparisonBudgetFallback`.

## Registered canonical digest domains

Registered in [`registries/DIGEST_DOMAINS.md`](../registries/DIGEST_DOMAINS.md):

1. `SCHEMA-DOMAIN-ACTIVITY-SENTINEL-POLICY-001` — `fss.activity_sentinel_gate_policy.v1`
2. `SCHEMA-DOMAIN-ACTIVITY-SENTINEL-DECISION-001` — `fss.activity_sentinel_gate_decision.v1`
3. `SCHEMA-DOMAIN-ACTIVITY-SENTINEL-AUDIT-001` — `fss.activity_sentinel_gate_audit.v1`

## Verification

```sh
scripts/e2e/run.sh scripts/e2e/fss_078_activity_sentinel_gate.sh
```

## Explicit claim boundary (No-Claim)

This proof verifies deterministic pure-Rust activity/sentinel gate scheduling, pixel-change foreground composition, non-suppressible sentinel floors against synthetic quiet/camouflaged sequences, budget fallback, pressure shedding, and crash/restart recovery. It does not claim held-out real-world event recall/AUPR (covered by `FSS-080` / `TEST-MODEL-QUALITY-001`) or `GATE-080` release authority.
