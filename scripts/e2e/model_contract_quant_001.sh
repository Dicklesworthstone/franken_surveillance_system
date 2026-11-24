#!/usr/bin/env bash
# MODEL-QUANT-001 (fss-x4a.14.23.4, INT-FT-004): Quantization creates an immutable package
# generation and requires both tensor-level differential and held-out event-level quality evidence.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/model_contract_quant_001.sh"
e2e_init "model_contract_quant_001" "fss-x4a.14.23.4" "$@"
e2e_cargo_test "fss-model-ir" "model_runtime_contracts_suite" "model_quant_001_package_generation_and_tensor_plus_event_evidence"
e2e_summary
