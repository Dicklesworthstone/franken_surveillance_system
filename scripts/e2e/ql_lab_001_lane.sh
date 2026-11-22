#!/usr/bin/env bash
# QL-LAB-001 (`fss-x4a.29.3`) E2E reusable deterministic_lab qualification lane & verifier suite.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/ql_lab_001_lane.sh"
e2e_init "ql_lab_001_lane" "fss-x4a.29.3" "$@"

e2e_step "ql_lab_001_unit_fault_and_standalone_verifier_tests" -- python3 -m unittest -v tests/test_ql_lab_001_lane.py
e2e_expect_exit "ql_lab_001_unit_fault_and_standalone_verifier_tests" 0

e2e_step "ql_lab_001_cli_direct_run" -- python3 scripts/ql_lab_lane.py run --seed 20260831
e2e_expect_exit "ql_lab_001_cli_direct_run" 0

e2e_summary
