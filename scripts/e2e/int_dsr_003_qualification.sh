#!/usr/bin/env bash
# INT-DSR-003 (`fss-x4a.27.56.5`) E2E complete custody integration gate qualification suite.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/int_dsr_003_qualification.sh"
e2e_init "int_dsr_003_qualification" "fss-x4a.27.56.5" "$@"

e2e_step "int_dsr_003_aggregate_unit_and_fault_tests" -- python3 -m unittest -v tests/test_int_dsr_003_qualification.py
e2e_expect_exit "int_dsr_003_aggregate_unit_and_fault_tests" 0

e2e_step "int_dsr_003_cli_aggregate_root_proof" -- python3 scripts/dsr_admission_gate.py qualify-int-dsr-003
e2e_expect_exit "int_dsr_003_cli_aggregate_root_proof" 0

e2e_summary
