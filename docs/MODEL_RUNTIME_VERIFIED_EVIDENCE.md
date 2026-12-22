# Pure-Rust Model Runtime — Verified Vertical-Contract Evidence

This document records verified, retained evidence for completed WP-080 pure-Rust model-runtime
vertical contracts under `#![forbid(unsafe_code)]` with zero foreign production runtime paths.
The normative architecture specification remains byte-identical across
`PURE_RUST_MODEL_RUNTIME.md` and `docs/PURE_RUST_MODEL_RUNTIME.md`.

## Verified Contracts

- **FSS-139 — Scalar operator executor for first detector graph (`fss-x4a.14.10`):**
  - End-to-end execution of the digest-pinned, Apache-2.0 licensed `MOD-YOLOXNANO-001` package
    (`models/yolox-nano/yolox_nano.fmpk`) through `KernelBackend::ScalarReference` matches the
    laboratory ONNX Runtime oracle (`crates/fss-reference/tests/fixtures/yolox_nano/conformance.txt`),
    preserves cold-reload bit-reproducibility, separates scalar vs optimized kernel generations,
    refuses tampered archives/masks/sources/dtypes/non-finite inputs/stale generations/V2-only ops
    in V1 graphs/unsupported IR versions, drains cleanly under cooperative cancellation and budget
    pressure, and never mutates deployment authority or launders abstention/empty frames into
    negative evidence.
  - Verified by `scripts/e2e/run.sh scripts/e2e/fss_139_scalar_detector_executor.sh`
    (`fss_139_scalar_detector_contract`), `scalar_executor_contract`, `model_receipt_contract`,
    `yolox_nano_conformance`, and `yolox_package_detect`.
- **FSS-140 — Shape/layout/liveness and deterministic arena scratch planner (`fss-x4a.14.11`):**
  - `fss_model_ir::memory::MemoryPlan` + `ArenaSlotPlan` (`SCHEMA-DOMAIN-MODEL-ARENA-PLAN-001`,
    domain `fss.model_arena_slot_plan.v1`) and `fss_reference::planned_scalar::CompiledScalarPlan`
    separate persistent inputs, pinned outputs, reusable ephemeral activation slots, and per-node
    kernel scratch; verify anti-aliasing over strictly disjoint inclusive intervals; enforce
    fragmentation and arena byte ceilings with deterministic fallback (`compile_with_fallback`);
    and bind `ArenaSlotPlan` digests into `ScalarMemoryReceipt`. See `docs/MODEL_MEMORY_PLANNING.md`.
  - Verified by `scripts/e2e/run.sh scripts/e2e/fss_140_scratch_planner.sh`
    (`fss_140_scratch_planner_contract`), `fss-model-ir` `memory_plan_contract` + `model_ir_contract`,
    and `planned_scalar_contract`.
- **FSS-141 — Static kernel dispatch and canonical decision-path receipts (`fss-x4a.14.12`):**
  - `fss_reference::optimized_executor::StaticDispatchReceipt`
    (`SCHEMA-DOMAIN-KERNEL-DISPATCH-RECEIPT-001`, domain `fss.model_kernel_dispatch_receipt.v1`),
    `NodeDispatchDecision`, `DispatchClass` (`OptimizedKernel`, `FusedIntoProducer`,
    `ScalarReferenceFallback`), and `DispatchReason` record an explicit, anti-omission 1:1
    decision for every canonical topological node in `OptimizedGraph::prepare` and
    `StaticDispatchReceipt::for_scalar_reference`, including exact producer links for statically
    fused Conv2d+SiLU consumers and explicit fallback reasons.
  - Verified by `scripts/e2e/run.sh scripts/e2e/fss_141_static_dispatch.sh`
    (`fss_141_static_dispatch_contract`) and `fss-reference --lib optimized_executor` (22/22).
- **FSS-142 — Packed-weight and tiled CPU matrix kernels in safe Rust (`fss-x4a.14.13`):**
  - `fss_reference::optimized_executor` (`conv.rs`, `matmul.rs`, `pointwise.rs`, `layout.rs`)
    executes packed-weight Conv2d (dense row-GEMM `MR=4 x NR=8`, pointwise 1x1 flattened GEMM,
    depthwise, grouped, dilated, and fused Conv2d+bias+SiLU), 4x8 tiled batched broadcast MatMul,
    and structured scoped multi-threading (`ExecThreads` bounded by `1..=MAX_EXEC_THREADS`) under
    `#![forbid(unsafe_code)]` with 0-ULP bit-identical parity against `ScalarExecutor` (including
    `-0.0`, subnormals, huge magnitudes, and NaNs).
  - Verified by `scripts/e2e/run.sh scripts/e2e/fss_142_packed_tiled_kernels.sh`
    (`fss_142_packed_tiled_kernels_contract`) and `fss-reference --lib optimized_executor` (22/22).
- **FSS-143 — Preprocess/postprocess fusion laws and reference tests (`fss-x4a.14.14`):**
  - `fss_reference::preprocess_postprocess_fusion` (`SCHEMA-DOMAIN-PREPROCESS-FUSION-001`,
    `SCHEMA-DOMAIN-POSTPROCESS-FUSION-001`) provides single-pass inline mask-before-resample +
    resize/letterbox + color + scale + NCHW scatter (`execute_fused_preprocess`) and fused dense-head
    validation + decode + unletterbox + integral-image privacy screening + canonical class-aware NMS
    (`execute_fused_postprocess`, `run_class_aware_nms`), certified 0-ULP bit-identical to unfused
    reference with zero privacy leakage across bilinear 4-tap edges.
  - Verified by `scripts/e2e/run.sh scripts/e2e/fss_143_fusion_laws.sh`
    (`fss_143_fusion_laws_contract`).
- **FSS-144 — PyTorch/ONNX lab-only operator/model differential harness (`fss-x4a.14.15`):**
  - `fss_model_ir::differential` (`SCHEMA-DOMAIN-MODEL-DIFF-HARNESS-001`, domain
    `fss.model_differential_harness.v1`) provides a production-pure sealed differential verifier,
    exact IEEE-754 ULP comparator, forensic divergence pinpointing (`ForensicDivergence`), and
    strict `# fss.model_operator_oracle.v1` fixture parser. The isolated offline laboratory script
    `scripts/model_differential_oracle.py` generates/verifies the 23-operator sealed NumPy fixture
    (`crates/fss-model-ir/tests/fixtures/model_differential/operator_oracle_v1.txt`) covering all
    23 frozen F32 Model IR v1/v2 operators and honestly probes absent lab `onnxruntime`/`torch`
    engines as typed `unexercised` / `oracle_unavailable`.
  - Verified by `scripts/e2e/run.sh scripts/e2e/fss_144_model_differential_harness.sh`
    (lab fixture verify + `scripts/foreign_model_runtime_absence.py` +
    `model_differential_harness_contract`: 23/23 operators `Agree` vs lab oracle, 23/23
    `ExactBitIdentical` 0-ULP scalar vs optimized).
- **FSS-145 — Classify model oracle results as agree/diverge/error-only/unexercised (`fss-x4a.14.16`):**
  - `fss_model_ir::differential::OracleClassification` (`Agree`, `Diverge`, `ErrorOnly`,
    `Unexercised`), 13-variant `ClassificationSubReason`, `DifferentialCampaignReceipt`
    (`SCHEMA-DOMAIN-MODEL-ORACLE-CLASSIFICATION-001`, domain
    `fss.model_oracle_classification.v1`), and `CampaignVerdict` enforce the anti-laundering
    rollup law (`ErrorOnly` and `Unexercised` never upgrade into `Agree` or `QualifiedAgree`).
  - Verified by `scripts/e2e/run.sh scripts/e2e/fss_145_oracle_classification.sh`.
- **FSS-146 — Quantized model generation and calibration receipts (`fss-x4a.14.17`):**
  - `fss_model_ir::quantization` (`SCHEMA-DOMAIN-MODEL-QUANT-GENERATION-001` =
    `fss.model_quantized_generation.v1`, `SCHEMA-DOMAIN-MODEL-QUANT-CALIBRATION-001` =
    `fss.model_quant_calibration_receipt.v1`) provides deterministic pure-Rust weight calibration,
    packing, dequantization, and weight-only quantized MatMul across 4 schemes
    (`SymmetricInt8PerTensor`, `SymmetricInt8PerChannel`, `AsymmetricUint8PerTensor`, nibble-packed
    `GroupWiseInt4WeightOnly`), immutable generation separation with higher-precision protected ops
    and `rollback_root`, `MODEL-INV-006` anti-mixed-score-space enforcement, and held-out
    calibration/quality gate receipts refusing corpus leakage and throughput-only activation.
  - Verified by `scripts/e2e/run.sh scripts/e2e/fss_146_quantized_generation.sh`
    (`model_quantization_contract`).
- **FSS-150 — CPU thermal/pressure-aware model scheduler with hard floors (`fss-x4a.14.21`):**
  - `fss_model_ir::scheduler::ModelScheduler` (`SCHEMA-DOMAIN-MODEL-SCHEDULER-RECEIPT-001`,
    domain `fss.model_scheduler_receipt.v1`) governs bounded priority queueing, thermal/memory/CPU
    pressure throttling, privacy-isolated batching, `SafetyCritical` hard floors
    (`min_safety_threads`, `reserved_safety_queue_slots`, `reserved_safety_memory_bytes`),
    `DEC-MODEL-ROUTE-001` `ScalarReferenceFallback` routing under critical memory pressure,
    fail-safe clamping on stale/missing/skewed telemetry, cooperative cancellation drain, and
    crash-to-`Indeterminate` explicit reconciliation.
  - Verified by `scripts/e2e/run.sh scripts/e2e/fss_150_model_scheduler.sh`
    (`model_scheduler_contract`, 6/6 E2E steps + 200-step conservation property suite + real
    `OptimizedGraph::run_threaded` / `ScalarExecutor` / `ArenaSlotPlan` execution).
- **Normative Model-Runtime Invariants (`MODEL-INV-002/003/004/005/007/009`):**
  - `MODEL-INV-002` (`fss-x4a.14.23.8`, one preprocessing program): versioned pure-Rust
    `PreprocessProgram` and graph-embedded `transform_onnx_image` (RGB vs BGR distinct canonical IR
    digests), fail-closed non-finite/zero-std transform refusal, and cooperative cancellation drain;
    verified by `scripts/e2e/run.sh scripts/e2e/model_inv_002_one_preprocess.sh`.
  - `MODEL-INV-003` (`fss-x4a.14.23.9`, typed tensor semantics): distinct canonical digests across
    shape/dtype/generation/transposed layout/quantization over identical IEEE-754 storage bytes,
    fail-closed non-contiguous reshape, out-of-bounds slicing, and canonical framing corruption
    (`BadMagic`, `UnknownVersion`, `Trailing`, `Truncated`); verified by
    `scripts/e2e/run.sh scripts/e2e/model_inv_003_typed_tensors.sh`.
  - `MODEL-INV-004` (`fss-x4a.14.23.10`, deterministic reference execution): node-order-invariant
    canonical encoding, `ScalarExecutor`, `ArenaSlotPlan`, `StaticDispatchReceipt`, and 1/2/4-thread
    `OptimizedGraph` bit-exact parity plus `Unexercised` oracle quarantine anti-laundering; verified
    by `scripts/e2e/run.sh scripts/e2e/model_inv_004_deterministic_reference.sh`.
  - `MODEL-INV-005` (`fss-x4a.14.23.11`, outputs are derived evidence): orthogonal
    `ProvenanceClass` / `KnowledgeState` axes, `QualificationReceipt.grants_activation_authority == false`,
    non-auto-activating shadow runs, fail-closed `AuthorityRefused` when cognitive-plane capability
    attempts `prepare_activation`, and shadow-only `QuantActivationDecision::AdmittedForShadow`;
    verified by `scripts/e2e/run.sh scripts/e2e/model_inv_005_derived_evidence.sh`.
  - `MODEL-INV-007` (`fss-x4a.14.23.13`, no runtime download or code execution): zero foreign model
    runtime paths (`scripts/foreign_model_runtime_absence.py`, 8/8 negative controls), bare and
    namespaced `"latest"` alias refusals, fail-closed `VerificationFailed` when
    `offline_only_verified` or `license_approved` is false, and unsupported IR version refusal;
    verified by `scripts/e2e/run.sh scripts/e2e/model_inv_007_no_runtime_download.sh`.
  - `MODEL-INV-009` (`fss-x4a.14.23.15`, optimization is semantics-preserving): 0-ULP bit-identical
    Conv2d+SiLU+Softmax parity across `ScalarExecutor` and 1/2/4-thread `OptimizedGraph`,
    weight-only quantized MatMul within declared numeric tolerance, fail-closed refusal of
    throughput-only activation (`+100%` throughput gain with AUPRC/rare-recall regression yields
    `RejectedQualityRegression`), and differential detection of injected 1-element drift as
    `OracleClassification::Diverge` / `CampaignVerdict::Diverged`; verified by
    `scripts/e2e/run.sh scripts/e2e/model_inv_009_optimization_semantics.sh`.
  - `MODEL-ACCEL-001` (`fss-x4a.14.23.5`, bounded-tensor-job accelerator isolation):
    `fss_model_ir::accelerator` (`SCHEMA-DOMAIN-MODEL-ACCEL-JOB-RECEIPT-001`, domain
    `fss.model_accelerator_job_receipt.v1`) enforces zero credentials, zero canonical-ledger
    mutation, zero effect authority, zero network access, bounded input/output/scratch/deadline
    envelopes, cooperative cancellation, seamless pure-Rust CPU scalar reference fallback across
    all hardware/transient failures, and fail-closed quarantine on numeric divergence or device
    generation mismatch; verified by `scripts/e2e/run.sh scripts/e2e/model_accel_001_bounded_tensor_job.sh`.
- **Machine Model-Runtime Contracts (`MODEL-OPERATOR-001`, `MODEL-PLAN-001`, `MODEL-CPU-001`, `MODEL-QUANT-001`, `MODEL-ORACLE-001`):**
  - `MODEL-OPERATOR-001` (`fss-x4a.14.23.1`, `INT-FT-001`): `fss_model_ir::op_semantics`
    (`OPERATOR_SEMANTICS_V2`, `OperatorDTypeRule`, `OperatorLayoutRule`,
    `OperatorAliasPolicy::MaterializedNoInputAlias`, `OperatorNumericSemantics`, checked
    `OperatorResourceFormula`) delivers complete machine-readable dtype/layout/alias/numeric/resource
    semantics for all 24 frozen V1+V2 operators aligned 1:1 with `OPERATOR_SPECS_V2` and
    `architecture/model_runtime_registry.json` (`OP-SQRT-001` `8*N`, `OP-ERF-001` `896*N`,
    `cancel_poll_stride=64`), preserving unchanged V1/V2 freeze digests; verified by
    `scripts/e2e/run.sh scripts/e2e/model_contract_operator_001.sh`
    (`model_runtime_contracts_suite::model_operator_001_closed_typed_semantics_and_resource_formulas`).
  - `MODEL-PLAN-001` (`fss-x4a.14.23.2`, `INT-FT-002`): shape-specialized graph validation,
    node-order-invariant `MemoryPlan` + `ArenaSlotPlan` with deterministic fallback, static
    `StaticDispatchReceipt`, hard `MemoryPlanLimits` + `ExecBudget` + cooperative cancellation
    drain, and `ModelScheduler` hard-floor admission under critical host pressure; verified by
    `scripts/e2e/run.sh scripts/e2e/model_contract_plan_001.sh`
    (`model_runtime_contracts_suite::model_plan_001_shape_specialized_graph_memory_plan_and_bounds`).
  - `MODEL-CPU-001` (`fss-x4a.14.23.3`, `INT-FT-003`): `verify_cpu_kernel_interchangeability`
    across `CpuKernelClass::{Fused, SimdPacked, Parallel { threads: 2 }, Parallel { threads: 4 }, TiledMatMul, QuantizedWeightOnly}` certifies 0-ULP bit-identical Conv2d+SiLU+Softmax and
    tiled MatMul parity vs `ScalarExecutor`, bounded quantized MatMul parity, and fail-closed
    `KernelInterchangeabilityRefused` on injected divergence, wrong oracle anchor, or zero-thread
    parallel claims; verified by `scripts/e2e/run.sh scripts/e2e/model_contract_cpu_001.sh`
    (`model_runtime_contracts_suite::model_cpu_001_kernel_interchangeability_within_numeric_envelope`).
  - `MODEL-QUANT-001` (`fss-x4a.14.23.4`, `INT-FT-004`): distinct quantized model generations
    (`QuantizedModelGeneration`) with protected high-precision ops and `rollback_root`,
    `QuantizationCalibrationReceipt` requiring both `QualifiedAgree` tensor differential and
    held-out event quality/calibration gates, `ModelLifecycleManager` shadow-first staging without
    auto-activation, and adversarial refusals for same-generation reuse, mixed score space
    (`MODEL-INV-006`), calibration/eval leakage, unqualified tensor differential, and
    throughput-only waivers; verified by `scripts/e2e/run.sh scripts/e2e/model_contract_quant_001.sh`
    (`model_runtime_contracts_suite::model_quant_001_package_generation_and_tensor_plus_event_evidence`).
  - `MODEL-ORACLE-001` (`fss-x4a.14.23.6`, `QL-MODEL-001`): `OracleEngineKind` production-closure
    fencing, `TaintedLaboratoryOutput` (`tainted-laboratory-output`) fail-closed refusal of
    production evidence and effect admission plus unpinned/`"latest"`/zero-thread/tampered oracle
    rejections, 23/23 sealed NumPy operator fixture verification, and `foreign_model_runtime_absence.py`
    zero-violation audit; verified by `scripts/e2e/run.sh scripts/e2e/model_contract_oracle_001.sh`
    (`model_runtime_contracts_suite::model_oracle_001_tainted_laboratory_output_and_production_isolation`).
- **Remaining Model-Runtime Invariants, `frankentorch` Admission Gates (`INT-FT-001..004`), `QL-MODEL-001`, and `WPQ-080`:**
  - `MODEL-INV-001` (`fss-x4a.14.23.7`), `MODEL-INV-006` (`fss-x4a.14.23.12`), `MODEL-INV-008`
    (`fss-x4a.14.23.14`), `MODEL-INV-010` (`fss-x4a.14.23.16`), `MODEL-PACKAGE-001`
    (`fss-x4a.14.23.17`), `MODEL-RECEIPT-001` (`fss-x4a.14.23.18`), and `INT-FT-001..004`
    (`fss-x4a.27.56.16..19`) are qualified and retained under `qualification-artifacts/int-ft-001..004/`.
  - `QL-MODEL-001` (`fss-x4a.29.7`): reusable 8-step, 5-pillar local qualification lane
    (`scripts/lanes/model.sh`, wired into `scripts/qualify.sh --lane model`) passed **1,236**
    compiled pure-Rust tests across **72** suites + 26/26 `foreign_model_runtime_absence.py`
    negative controls + standalone full-5-pillar receipt verification
    (`qualification-artifacts/ql-model-001/run_20261216T074350Z/model-receipt.json`).
  - `WPQ-080` (`fss-x4a.14.22`): integrated qualification bundle
    (`scripts/e2e/wpq_080_integrated_qualification.sh`) verified all 41 closed child beads,
    retained `QL-MODEL-001` + `INT-FT-001..004` proofs, and **154** live compiled pure-Rust tests
    across **16** suites (`qualification-artifacts/wpq-080/summary_20261216T075303Z.json`).

## Explicit Non-Claims

These vertical-contract proofs do not certify held-out real-world deployment detection recall,
calibrated deployment event probabilities, OS process RSS / allocator ceilings, live hardware
thermal-sensor drivers, live PyTorch/ONNX execution on hosts without isolated lab venvs,
accelerator/GPU execution (`INT-FT-005`), or aggregate release gate `GATE-050` completion.
