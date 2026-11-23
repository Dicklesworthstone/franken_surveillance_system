# Integrated Mechanical-Sympathy and Operation-Cost Doctrine (`DOC-039`)

## Purpose

`crates/fss-tensor/src/mechanical_sympathy.rs` enforces `DOC-039` (`fss-x4a.5.39`): performance
and resource economy as a first-class semantic contract coupled to
`architecture/operation_cost_registry.toml` (`gen:fss1:operation-cost-v2`), `FSS-058` buffer
accounting, `FSS-119` generation-leased frame pools, and `FSS-120` source-to-tensor lineage.

## Core Contract

- **15-Dimension Operation-Cost Witness & Pre-Optimization Gate (`OptimizationAdmissionGate`):**
  Binds every hot operation to a registered `COST-*` row, `operation_cost_generation`, non-lab
  `registry_digest`, `scalar_oracle_digest`, registered `NumericTolerance`, and 15-axis
  `OperationCostVector` (`bytes_read`, `bytes_written`, `copies`, `allocations`,
  `peak_resident_bytes`, `max_queue_depth`, `lock_acquisitions`, `io_syscalls`, `cpu_micros`,
  `accelerator_micros`, `energy_millijoules`, `model_graph_work_units`, `tokens`,
  `privacy_exposure_bps`, `operator_burden_ms`). Blocks missing cost rows, faster false results
  violating scalar tolerance, coalesced terminal transitions or coverage-loss samples, and silent
  cost regressions.
- **Generation-Fenced Bounded Cache (`GenerationFencedCache`):** Separated from canonical truth
  (`may_claim_canonical_truth() == false`, `may_claim_source_evidence() == false`), bounded by
  entries and bytes with deterministic FIFO eviction, critical-pressure refusal, and fail-closed
  eviction on generation drift.
- **Narrow Bounded Fair Flat Combiner (`BoundedFlatCombiner`):** Single-owner (zero global locks
  or singletons), bounded batch/queue sizes, strict FIFO starvation-free fairness within
  `max_wait_rounds`, cooperative pre-execution ticket cancellation, and canonical batch receipts.
- **Bounded Non-Coalescing Priority Channel (`BoundedWorkChannel`):** Sheds `NormalDerived` items
  explicitly under backpressure while reserving a dedicated non-coalescing floor for
  `TerminalTransition` and `CoverageLoss` notices.
- **Raw-Sample Benchmark Distribution (`BenchmarkDistribution`, `fss.operation_cost_measurement.v1`):**
  Retains raw microsecond samples alongside exact nearest-rank `p50`/`p95`/`p99`/`max`, integer
  throughput, cold/warm/adversarial regime, pressure tier, OS/arch/toolchain/profile provenance,
  and canonical `INV-010` JSONL proof receipts.

## Verification

- Registry validation: `python3 scripts/slo_validate.py --quiet`
- Unit + integration contract suite:
  `RUSTUP_TOOLCHAIN=nightly-2026-08-31 RCH_REQUIRE_REMOTE=1 rch exec -- cargo test -j 1 --locked --offline -p fss-tensor --lib mechanical_sympathy:: --test doc_039_mechanical_sympathy_contract -- --nocapture`
- Structured E2E wrapper: `scripts/e2e/doc_039_mechanical_sympathy.sh` (`--list` supported).

## No-Claim Boundary

This module and its tests verify pure-Rust mechanical-sympathy invariants, registered cost-row
admission gating, bounded caches/combiners/channels, and live hot-path latency distributions in
`fss-tensor`. They do **not** measure physical hardware power/energy rails, execute standalone
bash wrapper runs under `lib.sh`, or certify fleet-wide `SLO-*` release qualification.
