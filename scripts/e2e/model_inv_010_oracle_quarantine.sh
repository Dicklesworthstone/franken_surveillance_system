#!/usr/bin/env bash
# MODEL-INV-010 (fss-x4a.14.23.16): Oracle quarantine qualification E2E.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/model_inv_010_oracle_quarantine.sh"
e2e_init "model_inv_010_oracle_quarantine" "fss-x4a.14.23.16" "$@"

e2e_step "foreign_model_runtime_absence" -- python3 scripts/foreign_model_runtime_absence.py
e2e_expect_exit "foreign_model_runtime_absence" 0

e2e_step "lab_oracle_absence" -- python3 scripts/lab_oracle_absence.py
e2e_expect_exit "lab_oracle_absence" 0

e2e_step "model_inv_010_unit_fault_and_verifier_tests" -- python3 -m unittest -v tests/test_model_inv_010_oracle_quarantine.py
e2e_expect_exit "model_inv_010_unit_fault_and_verifier_tests" 0

e2e_step "model_inv_010_direct_cli_run" -- python3 scripts/model_inv_010_oracle_quarantine.py run --seed 20260831
e2e_expect_exit "model_inv_010_direct_cli_run" 0

e2e_summary
