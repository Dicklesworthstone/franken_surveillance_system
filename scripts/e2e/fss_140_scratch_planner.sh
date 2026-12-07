#!/usr/bin/env bash
# FSS-140 (`fss-x4a.14.11`) E2E verification: shape/layout/liveness and alignment-aware
# deterministic buffer-slot arena scratch planner. Verifies YOLOX-Nano full detector graph and
# 12-node `detector_split_pool.onnx` / 10-layer chain ScratchArenaPlan slot reuse (80%
# activation reuse), 256-DAG pairwise zero-aliasing oracle, fragmentation/cap fallback,
# bit-exact ScalarExecutor/CompiledScalarPlan parity & receipt binding, fail-closed wire checks,
# and exhaustive checkpoint cancellation through the standard structured JSON-lines E2E harness.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_140_scratch_planner.sh"

e2e_init "fss_140_scratch_planner" "fss-x4a.14.11" "$@"

e2e_cargo_test "fss-reference" "fss_140_scratch_planner_contract"

e2e_summary
