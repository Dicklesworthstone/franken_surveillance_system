#!/usr/bin/env bash
# MODEL-INV-009 (fss-x4a.14.23.15): Optimization is semantics-preserving — fusion, tiling,
# threading, and quantization match reference semantics within declared numeric policy, and
# throughput gains NEVER excuse quality regression.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/model_inv_009_optimization_semantics.sh"
e2e_init "model_inv_009_optimization_semantics" "fss-x4a.14.23.15" "$@"
e2e_step "foreign_runtime_absence" python3 scripts/foreign_model_runtime_absence.py
e2e_cargo_test "fss-model-ir" "model_invariants_contract" "model_inv_009_optimization_is_semantics_preserving"
e2e_summary
