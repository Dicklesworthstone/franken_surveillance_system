#!/usr/bin/env bash
# FSS-150 (fss-x4a.14.21): CPU thermal/pressure-aware model scheduler with hard floors e2e.
# Verifies hard-floor protection under Critical thermal/pressure, DEC-MODEL-ROUTE-001 scalar
# fallback with 0-ULP bit-identical real kernel execution, stale/missing/skewed telemetry clamping,
# privacy-isolated batching, cooperative cancellation, crash-to-indeterminate reconciliation,
# and 200-step randomized conservation property invariants.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_150_model_scheduler.sh"
e2e_init "fss_150_model_scheduler" "fss-x4a.14.21" "$@"
e2e_cargo_test "fss-model-ir" "model_scheduler_contract"
e2e_summary
