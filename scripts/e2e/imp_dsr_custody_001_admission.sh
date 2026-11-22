#!/usr/bin/env bash
# IMP-DSR-CUSTODY-001 / INT-DSR-003 (`fss-x4a.27.37`) E2E custody admission suite.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/imp_dsr_custody_001_admission.sh"
e2e_init "imp_dsr_custody_001_admission" "fss-x4a.27.37" "$@"

e2e_step "imp_dsr_custody_001_unit_and_custody_tests" -- python3 -m unittest -v tests/test_imp_dsr_custody_001_admission.py
e2e_expect_exit "imp_dsr_custody_001_unit_and_custody_tests" 0

e2e_step "imp_dsr_custody_001_cli_gate_proof" -- python3 scripts/dsr_admission_gate.py check-imp-dsr-custody-001
e2e_expect_exit "imp_dsr_custody_001_cli_gate_proof" 0

e2e_summary
