#!/usr/bin/env bash
# MODEL-INV-002 (fss-x4a.14.23.8): One preprocessing program — versioned pure-Rust operators,
# zero Python preprocessing side channel, fail-closed invalid transforms and cancellation.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/model_inv_002_one_preprocess.sh"
e2e_init "model_inv_002_one_preprocess" "fss-x4a.14.23.8" "$@"
e2e_step "foreign_runtime_absence" python3 scripts/foreign_model_runtime_absence.py
e2e_cargo_test "fss-model-ir" "model_invariants_contract" "model_inv_002_one_preprocessing_program"
e2e_summary
