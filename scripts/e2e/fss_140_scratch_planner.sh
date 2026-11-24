#!/usr/bin/env bash
# FSS-140 (fss-x4a.14.11): Shape/layout/liveness and deterministic buffer-slot arena scratch
# planner e2e. Runs YOLOX-Nano full detector graph liveness/arena reuse, 256-DAG anti-aliasing
# oracle, fragmentation/cap fallback, CompiledScalarPlan parity/receipt binding, and exhaustive
# checkpoint cancellation through the standard structured JSON-lines E2E harness.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_140_scratch_planner.sh"
e2e_init "fss_140_scratch_planner" "fss-x4a.14.11" "$@"
e2e_cargo_test "fss-reference" "fss_140_scratch_planner_contract"
e2e_summary
