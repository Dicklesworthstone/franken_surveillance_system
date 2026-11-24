# SLO-ALERT-001 Qualification (`fss-x4a.30.60`)

## Normative Target and Scope

- **SLO ID:** `SLO-ALERT-001` (`registries/SLOS.md`)
- **Target:** `p95 alert dispatch ≤ 3 s after policy corroboration`
- **Measurement Surface:** `healthy configured channel; delivery reported separately`
- **Owning Gates:** `GATE-060` (`fss-x4a.2.7`), `QL-RELEASE-001` (`fss-x4a.29.15`)
- **Owning Cost Row:** `COST-ALERT-001` (`architecture/operation_cost_registry.toml`)

## Measurement Contract

1. **Start/Stop Events & Delivery Separation:**
   - **Start event:** Authoritative two-domain corroborated event published to `DurableReferenceLedger` (`publish_reference_event`).
   - **Dispatch stop event (`SLO-ALERT-001`):** `prepare_reference_alert` -> authority revalidation -> durable commitment (`EffectState::Committed`) -> healthy-channel provider acceptance (`EffectState::AdapterAccepted`).
   - **Separate delivery reporting:** Independent external observation (`observe_reference_alert` -> `EffectState::Observed`) and terminal verification (`verify_reference_alert` -> `EffectState::Verified`, obligation `ObligationState::Verified`) are measured and sealed in separate fields (`separate_delivery_status`, `separate_delivery_verify_ms`, `separate_delivery_verified_trials`, `separate_delivery_verify_p95_ms`) and are never conflated with dispatch acceptance.
2. **Population & Denominator:**
   - `20` cold-start nominal trials (fresh `DurableReferenceLedger`, `InMemoryObjectStore`, `EffectJournal`, and `ReferenceAlertProvider` per trial) plus `40` warm steady-state nominal trials across healthy configured channels (`operator:oncall`, `operator:security-desk`, `operator:webhook-primary`) = `60` nominal trials (`0.95^60 < 0.05`, ensuring an exact finite nonparametric binomial 95% upper confidence bound on `p95`).
   - Failed or timed-out nominal trials remain in the denominator with `+inf` dispatch latency and are never removed to improve percentiles.
   - Unhealthy/outage channels are retained in raw telemetry under `UnhealthyChannelExcluded` and explicitly excluded from the healthy-channel nominal denominator.
3. **Fault-Conditioned Regimes (12 Mandatory):**
   - `LostAckIndeterminate` (proves `EffectState::Indeterminate`, blind retry refused with `ReconciliationRequired`, independent reconciliation -> `Verified` with 1 unique delivery)
   - `ProviderFailBeforeDelivery` (proves terminal `Failed` with failure proof and 0 deliveries)
   - `UncorroboratedSingleSensorRefused` (proves single-sensor `Hold` cannot prepare an alert)
   - `SensorTamperRefused` (proves `TamperLike` blocks alert preparation)
   - `StaleEventRevisionDisplaced` (proves superseded event refuses dispatch with `StaleEventAuthority` and auto-cancels with bound proof)
   - `DuplicateIdempotencyReplay` (proves conflicting channel and duplicate dispatch fail closed with 0 extra deliveries)
   - `ClockSkewRegression` (proves inverted dispatch timestamps fail before commit with 0 deliveries)
   - `CooperativeCancellation` (proves pre-commit cancellation seals terminal `Cancelled` and blocks subsequent dispatch)
   - `CrashRestartRecovery` (proves on-disk ledger reopen + `rehydrate_reference_alert_plan` exact parity)
   - `AdversarialOversizedChannel` (proves >256-byte and empty channels fail closed)
   - `UnhealthyChannelExcluded` (proves unhealthy channel failure is segregated from the healthy-channel denominator)
   - `PressureDegradedDispatch` (proves `FSS-121` Rung 5 optional-work shedding preserves safety-critical corroborated alert dispatch)
4. **Standalone Fail-Closed Verifier (`verify_gate_060_slo_alert_001`):**
   - Recomputes all digests (`fss.slo_alert_001_manifest.v1` and `fss.gate_060_slo_alert_001_verdict.v1`), statistics, Wilson 95% LCB, exact nonparametric binomial 95% UCB on `p95`, and `COST-ALERT-001` vector independently from raw trials.
   - Rejects all 15 breach, tamper, expiry, closure-drift, delivery-conflation, unhealthy-channel-conflation, obligation-leak, duplicate-delivery, semantic-regression, missing-fault, and overclaim classes.

## Honest Claim Boundary (No-Claim)

Passing this qualification certifies `QualifiedReferenceProviderChannelOnly` over local deterministic pure-Rust reference providers (`crates/fss-reference/src/slo_alert_001.rs`). It does **not** certify live internet SMS, push, email, or remote webhook carrier delivery networks, and `GATE-060` actively refuses any manifest claiming live external channel delivery or global `Achieved` status.

## Reproduction

```bash
FSS_E2E_CARGO_JOBS=1 scripts/e2e/run.sh scripts/e2e/slo_alert_001_qualification.sh
```
