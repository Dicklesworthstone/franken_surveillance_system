#!/usr/bin/env bash
# IMP-FMCP-BOUNDARY-001 admission qualification & retained proof bundle E2E (`fss-x4a.27.27`).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/imp_fmcp_boundary_001_qualification.sh"
e2e_init "imp_fmcp_boundary_001_qualification" "fss-x4a.27.27" "$@"

e2e_step "imp_fmcp_boundary_001_unit_fault_and_verifier_tests" -- python3 -m unittest -v tests/test_imp_fmcp_boundary_001_qualification.py
e2e_expect_exit "imp_fmcp_boundary_001_unit_fault_and_verifier_tests" 0

e2e_step "imp_fmcp_boundary_001_direct_cli_run" -- python3 scripts/imp_fmcp_boundary_001_qualification.py run --seed 20260831
e2e_expect_exit "imp_fmcp_boundary_001_direct_cli_run" 0

e2e_summary
