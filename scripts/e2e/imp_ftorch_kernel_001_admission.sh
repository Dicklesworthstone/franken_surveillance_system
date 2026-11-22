#!/usr/bin/env bash
# IMP-FTORCH-KERNEL-001 admission gate E2E (`fss-x4a.27.33`).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/imp_ftorch_kernel_001_admission.sh"
e2e_init "imp_ftorch_kernel_001_admission" "fss-x4a.27.33" "$@"

e2e_step "imp_ftorch_kernel_001_unit_differential_and_fault_matrix" -- python3 -m unittest -v tests/test_imp_ftorch_kernel_001_admission.py
e2e_expect_exit "imp_ftorch_kernel_001_unit_differential_and_fault_matrix" 0

e2e_step "imp_ftorch_kernel_001_direct_cli_run" -- python3 scripts/frankentorch_kernel_admission.py run --seed 20260831
e2e_expect_exit "imp_ftorch_kernel_001_direct_cli_run" 0

e2e_summary
