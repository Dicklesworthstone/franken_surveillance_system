# `MODEL-INV-010` — Oracle Quarantine Qualification

- **Bead:** `fss-x4a.14.23.16` (`MODEL-INV-010`)
- **Authoritative Byte-Identical Mirrors:** `PURE_RUST_MODEL_RUNTIME.md` and `docs/PURE_RUST_MODEL_RUNTIME.md`
- **Pinned Mirror SHA-256:** `12290ad6c104a642f6c7ef8f9e2f142a7815e923481b0932d3999dba648a609d`
- **Qualification Harness & Verifier:** `scripts/model_inv_010_oracle_quarantine.py`
- **Unit & Adversarial Fault Suite:** `tests/test_model_inv_010_oracle_quarantine.py`
- **E2E Runner:** `scripts/e2e/model_inv_010_oracle_quarantine.sh`

## Normative Invariant

> Laboratory PyTorch/ONNX/CUDA/OpenCV processes receive fixture/model data only, have no production
> credentials or effect capability, and produce signed/digested conformance artifacts. Production
> cannot invoke them by fallback.

## Enforcement Closure

| Layer | Enforcing Artifact | Guaranteed Boundary |
| --- | --- | --- |
| Type-level taint & production/effect refusal | `crates/fss-model-ir/src/differential.rs` (`TaintedLaboratoryOutput`, `OracleEngineKind`) | Foreign laboratory engines (`OnnxRuntimeCpu`, `PyTorchCpu`, `NumPyReference`) return `may_enter_production_closure() == false`, `may_trigger_effect_path() == false`, and fail closed on `admit_to_production_evidence` / `admit_to_effect_path`. |
| Compile-time lab surface quarantine | `crates/fss-runtime/src/lib.rs`, `crates/fss-runtime/src/lab.rs`, `scripts/lab_oracle_absence.py` | `lab-oracle` feature is never default; zero ungated references outside `fss-runtime/src/lab.rs`; region-owned drain obligations (`LabSession`). |
| Zero foreign model runtime closure | `scripts/foreign_model_runtime_absence.py` | Zero foreign ML/CV crates in `Cargo.lock`, zero bindings/subprocesses/dlopen/build-script links in production sources, verified against 8 active negative controls. |
| Closed-world MCP escape-hatch guard | `crates/fss-runtime/src/mcp_escape_guard.rs` | Blocks `GenericModelEscape`, `GenericCodecEscape`, and `GenericShell` across MCP/CLI. |
| Accelerator independence | `crates/fss-model-ir/src/accelerator.rs` (`AcceleratorIsolationEnvelope`) | Zero credentials, ledger mutation, effect authority, or network access; CPU correctness independence required. |
| Sealed offline lab drivers | `scripts/model_differential_oracle.py`, `scripts/yolox_nano_oracle.py` | Fixture/model-only offline conformance artifacts with explicit digests, strictly outside `crates/`. |

## Replay and Verification

```bash
scripts/e2e/run.sh scripts/e2e/model_inv_010_oracle_quarantine.sh
python3 scripts/model_inv_010_oracle_quarantine.py run --bundle-dir /tmp/model-inv-010 --seed 20260831
python3 scripts/model_inv_010_oracle_quarantine.py verify-bundle --bundle-dir /tmp/model-inv-010
```
