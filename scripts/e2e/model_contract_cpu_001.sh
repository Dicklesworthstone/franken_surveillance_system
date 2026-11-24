#!/usr/bin/env bash
# MODEL-CPU-001 (fss-x4a.14.23.3, INT-FT-003): Scalar, tiled, SIMD-packed, fused, parallel, and
# quantized CPU implementations are interchangeable ONLY within their declared numeric envelope.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/model_contract_cpu_001.sh"
e2e_init "model_contract_cpu_001" "fss-x4a.14.23.3" "$@"
e2e_cargo_test "fss-model-ir" "model_runtime_contracts_suite" "model_cpu_001_kernel_interchangeability_within_numeric_envelope"
e2e_summary
