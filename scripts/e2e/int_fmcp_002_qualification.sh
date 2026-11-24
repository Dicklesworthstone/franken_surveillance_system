#!/usr/bin/env bash
# INT-FMCP-002 complete fastmcp_rust integration admission gate E2E (`fss-x4a.27.56.11`).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/int_fmcp_002_qualification.sh"
e2e_init "int_fmcp_002_qualification" "fss-x4a.27.56.11" "$@"

e2e_step "int_fmcp_002_unit_membership_composition_and_fault_matrix" -- python3 -m unittest -v tests/test_int_fmcp_002_qualification.py
e2e_expect_exit "int_fmcp_002_unit_membership_composition_and_fault_matrix" 0

e2e_step "int_fmcp_002_direct_cli_run" -- python3 scripts/int_fmcp_002_qualification.py run --seed 20260831
e2e_expect_exit "int_fmcp_002_direct_cli_run" 0

e2e_summary
