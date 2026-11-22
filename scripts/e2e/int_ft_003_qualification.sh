#!/usr/bin/env bash
# INT-FT-003 FrankenTorch kernel integration gate E2E (`fss-x4a.27.56.18`).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/int_ft_003_qualification.sh"
e2e_init "int_ft_003_qualification" "fss-x4a.27.56.18" "$@"

e2e_step "int_ft_003_unit_composition_and_fault_matrix" -- python3 -m unittest -v tests/test_int_ft_003_qualification.py
e2e_expect_exit "int_ft_003_unit_composition_and_fault_matrix" 0

e2e_step "int_ft_003_direct_cli_run" -- python3 scripts/int_ft_003_qualification.py run --seed 20260831
e2e_expect_exit "int_ft_003_direct_cli_run" 0

e2e_summary
