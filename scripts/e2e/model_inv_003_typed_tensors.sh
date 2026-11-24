#!/usr/bin/env bash
# MODEL-INV-003 (fss-x4a.14.23.9): Typed tensor semantics — shape/dtype/generation/strides/quant
# separation over identical raw bytes and fail-closed canonical framing corruption refusals.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/model_inv_003_typed_tensors.sh"
e2e_init "model_inv_003_typed_tensors" "fss-x4a.14.23.9" "$@"
e2e_cargo_test "fss-model-ir" "model_invariants_contract" "model_inv_003_typed_tensor_semantics"
e2e_summary
