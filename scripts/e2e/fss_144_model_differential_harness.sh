#!/usr/bin/env bash
# FSS-144 (fss-x4a.14.15): PyTorch/ONNX lab-only operator/model differential harness e2e.
# Verifies offline lab oracle fixture parity across all 23 frozen F32 operators against both
# ScalarExecutor and OptimizedGraph (0-ULP), honest unavailable-oracle reporting for missing
# lab onnxruntime/torch, foreign runtime production absence, and forensic divergence refusals.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_144_model_differential_harness.sh"
e2e_init "fss_144_model_differential_harness" "fss-x4a.14.15" "$@"
e2e_step "lab_oracle_fixture_verify" \
  python3 scripts/model_differential_oracle.py --engine numpy --verify \
  crates/fss-model-ir/tests/fixtures/model_differential/operator_oracle_v1.txt
e2e_step "lab_foreign_runtime_absence" \
  python3 scripts/foreign_model_runtime_absence.py
e2e_cargo_test "fss-model-ir" "model_differential_harness_contract"
e2e_summary
