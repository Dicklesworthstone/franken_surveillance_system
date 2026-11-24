#!/usr/bin/env bash
# MODEL-ACCEL-001 (fss-x4a.14.23.5): Bounded-tensor-job accelerator isolation —
# zero credentials/ledger/effect authority, deterministic CPU fallback, and divergence quarantine.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/model_accel_001_bounded_tensor_job.sh"
e2e_init "model_accel_001_bounded_tensor_job" "fss-x4a.14.23.5" "$@"
e2e_step "foreign_runtime_absence" python3 scripts/foreign_model_runtime_absence.py
e2e_cargo_test "fss-model-ir" "model_accelerator_contract"
e2e_summary
