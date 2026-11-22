#!/usr/bin/env bash
# IMP-DSR-001 / INT-DSR-001 (`fss-x4a.27.36`) E2E admission qualification suite.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/imp_dsr_001_admission.sh"
e2e_init "imp_dsr_001_admission" "fss-x4a.27.36" "$@"

e2e_step "imp_dsr_001_unit_differential_and_lifecycle_tests" -- python3 -m unittest -v tests/test_imp_dsr_001_admission.py
e2e_expect_exit "imp_dsr_001_unit_differential_and_lifecycle_tests" 0

e2e_step "imp_dsr_001_cli_gate_proof" -- python3 scripts/dsr_admission_gate.py check-imp-dsr-001
e2e_expect_exit "imp_dsr_001_cli_gate_proof" 0

e2e_summary
