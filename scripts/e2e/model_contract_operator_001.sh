#!/usr/bin/env bash
# MODEL-OPERATOR-001 (fss-x4a.14.23.1, INT-FT-001): Every frozen Model IR v1/v2 operator has
# typed shape/dtype/layout/alias/numeric semantics, scalar oracle, checked resource formula,
# and stable versioned ID with frozen canonical table digests.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/model_contract_operator_001.sh"
e2e_init "model_contract_operator_001" "fss-x4a.14.23.1" "$@"
e2e_cargo_test "fss-model-ir" "model_runtime_contracts_suite" "model_operator_001_closed_typed_semantics_and_resource_formulas"
e2e_summary
