#!/usr/bin/env bash
# MODEL-INV-007 (fss-x4a.14.23.13): No runtime download or code execution — lockfile/source/
# build-script production absence (8/8 negative controls), floating alias & offline-only refusals.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/model_inv_007_no_runtime_download.sh"
e2e_init "model_inv_007_no_runtime_download" "fss-x4a.14.23.13" "$@"
e2e_step "foreign_runtime_absence" python3 scripts/foreign_model_runtime_absence.py
e2e_cargo_test "fss-model-ir" "model_invariants_contract" "model_inv_007_no_runtime_download_or_code_execution"
e2e_summary
