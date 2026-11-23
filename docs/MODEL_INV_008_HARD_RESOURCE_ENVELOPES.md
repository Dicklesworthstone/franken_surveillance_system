# `MODEL-INV-008` — Hard Model Resource Envelopes

## Normative Contract & Provenance

- **Invariant ID:** `MODEL-INV-008` (`fss-x4a.14.23.14`)
- **Authoritative mirrors (byte-identical at SHA-256 `12290ad6c104a642f6c7ef8f9e2f142a7815e923481b0932d3999dba648a609d`):**
  - `PURE_RUST_MODEL_RUNTIME.md`
  - `docs/PURE_RUST_MODEL_RUNTIME.md`
- **Source wording:**
  > *"Every job reserves bounded input bytes, decoded pixels, tokens, activation memory, scratch memory, operator work, deadline, and output bytes. A bound violation yields typed failure or abstention, never host-wide OOM or unbounded queueing."*

## Implementation

- [`crates/fss-tensor/src/resource_envelope.rs`](../crates/fss-tensor/src/resource_envelope.rs):
  - `ModelResourceAxes` modeling all 8 normative axes (`input_bytes`, `decoded_pixels`, `tokens`,
    `activation_bytes`, `scratch_bytes`, `operator_work_units`, `deadline_ns`, `output_bytes`);
  - `HardResourceEnvelopePool` enforcing atomic all-or-nothing 8-axis pre-execution reservations +
    bounded queue depth (`max_queue_depth`, `safety_floor_slots`);
  - Non-collapsing `EnvelopeOutcome` distinguishing `Admitted`, `Committed`,
    `AbstainedUnderPressure`, `FailedBoundViolation`, `QueueFullRefused`,
    `UnsupportedCapability`, and `Cancelled`;
  - Explicit `EnvelopeCx` authority, 6-generation tuple pinning, pure-Rust closure enforcement
    (`foreign_runtime_absent == true`, `runtime_download_disabled == true`), tile-plan scratch
    binding (`check_tile_plan_against_reservation`), runtime overrun quarantine, indeterminate
    reconciliation, atomic generation rotation, and `close()` quiescence proof;
  - Sealed, tamper-evident `ModelResourceEnvelopeReceipt` (`INV-010`: `may_claim_source_evidence() == false`).
- [`crates/fss-tensor/tests/model_inv_008_hard_resource_envelopes.rs`](../crates/fss-tensor/tests/model_inv_008_hard_resource_envelopes.rs):
  proves exact mirror byte-identity + SHA-256 provenance, 8-axis boundary sweep with zero leaks,
  bounded queue + safety floor + pressure abstention, tile scratch check, runtime overrun quarantine,
  and secret-free logs.
- [`scripts/e2e/model_inv_008_hard_resource_envelopes.sh`](../scripts/e2e/model_inv_008_hard_resource_envelopes.sh)
  and [`scripts/lanes/model.sh`](../scripts/lanes/model.sh): standalone E2E runner + local model
  qualification lane wiring.

## Honest Claim Boundary (No-Claim)

Proves deterministic pure-Rust 8-axis hard resource envelopes, bounded queues, pressure abstention,
tile-scratch binding, runtime overrun quarantine, mirror provenance, and foreign-runtime absence in
`fss-tensor`. Does not measure physical OS cgroup OOM kills or execute standalone `scripts/lanes/model.sh`
across `fss-cli`.
