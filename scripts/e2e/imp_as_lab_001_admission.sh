#!/usr/bin/env bash
# IMP-AS-LAB-001 admission gate E2E (`fss-x4a.27.3`).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/imp_as_lab_001_admission.sh"
e2e_init "imp_as_lab_001_admission" "fss-x4a.27.3" "$@"

e2e_step "imp_as_lab_unit_differential_and_fault_matrix" -- python3 -m unittest -v tests/test_imp_as_lab_001_admission.py
e2e_expect_exit "imp_as_lab_unit_differential_and_fault_matrix" 0

e2e_step "imp_as_lab_direct_cli_run" -- python3 scripts/asupersync_lab_admission.py run --seed 20260831
e2e_expect_exit "imp_as_lab_direct_cli_run" 0

e2e_summary
