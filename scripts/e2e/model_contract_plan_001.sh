#!/usr/bin/env bash
# MODEL-PLAN-001 (fss-x4a.14.23.2, INT-FT-002): Deterministic shape-specialized graph and memory
# plan with arena anti-aliasing, static dispatch receipts, and hard resource/cancellation bounds.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/model_contract_plan_001.sh"
e2e_init "model_contract_plan_001" "fss-x4a.14.23.2" "$@"
e2e_cargo_test "fss-model-ir" "model_runtime_contracts_suite" "model_plan_001_shape_specialized_graph_memory_plan_and_bounds"
e2e_summary
