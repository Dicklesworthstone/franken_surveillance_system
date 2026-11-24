#!/usr/bin/env bash
# GOAL-016 safe extensibility narrow-protocol qualification E2E (`fss-x4a.1.19.16`).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/goal016_safe_extensibility_qualification.sh"
e2e_init "goal016_safe_extensibility_qualification" "fss-x4a.1.19.16" "$@"

e2e_step "goal016_unit_seam_and_fault_matrix" -- python3 -m unittest -v tests/test_goal016_safe_extensibility_qualification.py
e2e_expect_exit "goal016_unit_seam_and_fault_matrix" 0

e2e_step "goal016_direct_cli_run" -- python3 scripts/goal016_safe_extensibility_qualification.py run --seed 20260831
e2e_expect_exit "goal016_direct_cli_run" 0

e2e_summary
