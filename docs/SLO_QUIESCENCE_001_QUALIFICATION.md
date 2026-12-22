# SLO-QUIESCENCE-001 Qualification & GATE-010 Verifier (`fss-x4a.30.71`)

## Normative contract

- **SLO ID:** `SLO-QUIESCENCE-001` (`registries/SLOS.md`)
- **Target:** `zero owned tasks/processes/descriptors after bounded shutdown`
- **Measurement surface:** `all qualified adapters/model/codec hosts`
- **Owning gates:** `GATE-010` (`fss-x4a.2.2`) and `QL-RELEASE-001` (`fss-x4a.29.15`)

## Pure-Rust implementation

- Module: [`crates/fss-qual-sim/src/slo_quiescence_001.rs`](../crates/fss-qual-sim/src/slo_quiescence_001.rs) (`#![forbid(unsafe_code)]`)
- Contract test suite: [`crates/fss-qual-sim/tests/slo_quiescence_001_qualification_contract.rs`](../crates/fss-qual-sim/tests/slo_quiescence_001_qualification_contract.rs)
- E2E script: [`scripts/e2e/slo_quiescence_001_qualification.sh`](../scripts/e2e/slo_quiescence_001_qualification.sh)

### Real pure-Rust host quiescence trials (20 trials, zero discarded)

1. **10 nominal bounded-drain & quiescent-close trials** across:
   - `BufferAccountingLedger` (`FSS-058` codec/tensor buffer host: 1, 3, and 6 allocations)
   - `GenerationFramePool` (`FSS-119` frame-pool host: 1, 2, and 4 frames + reader leases)
   - `HardResourceEnvelopePool` (`MODEL-INV-008` 8-axis model host: 1 and 3 concurrent jobs)
   - Coordinated multi-host shutdown across all three hosts drained in reverse dependency order.
2. **10 mandatory fault / leak-refusal / cancel-drain / quarantine / stale / authority / pressure trials:**
   - Live buffer blocks `BufferAccountingLedger::close()` (`LeakedAllocationsOnClose`), then drains cleanly.
   - Live frame lease blocks `GenerationFramePool::close()` (`ActiveResourcesOnClose`), then drains cleanly.
   - Live model job blocks `HardResourceEnvelopePool::close()` (`ActiveReservationsOnClose`), then cancels cleanly.
   - Cooperative cancel-drain (`begin_drain` refuses new admissions -> cancels active jobs -> quiescent close).
   - Pre-cancelled reservation (`EnvelopeOutcome::Cancelled`) leaves zero leaked slots/axes.
   - Runtime overrun transitions pool to `Quarantined` while releasing 100% of live capacity (`0` residual).
   - `Indeterminate` state blocks close until `reconcile_indeterminate()`, then closes quiescently.
   - Stale generation and unauthorized `close()` calls refuse fail-closed.
   - Critical memory/thermal pressure forces typed `AbstainedPressure` with zero leaked tasks/descriptors.

### Standalone `GATE-010` verifier

- Enforces zero tolerance (`residual_tasks == 0`, `residual_hosts == 0`, `residual_descriptors == 0`, `residual_live_bytes == 0`), denominator integrity (failures never dropped), Wilson 95% lower confidence bound, independent SHA-256 digest & statistics recomputation, expiry, closure/generation fences, and anti-overclaim rejection across 12 failure classes.

## Honest claim boundary (No-Claim)

- Passing this qualification certifies `SLO-QUIESCENCE-001` strictly as `qualified_scoped_model_and_codec_hosts` for the pure-Rust `fss-tensor` model/codec host subsystems.
- It does **not** perform OS kernel `/proc` FD/PID sweeps across physical UVC/RTSP/vendor camera adapter daemons. `registries/SLOS.md` intentionally retains `SLO-QUIESCENCE-001` in status `target` until OS-process fleet audits are separately retained.
