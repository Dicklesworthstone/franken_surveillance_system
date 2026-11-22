#!/usr/bin/env bash
# REL-INV-010 (`fss-x4a.29.16.10`) E2E conformance suite: hosted CI is supplementary.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/rel_inv_010_hosted_supplementary.sh"
e2e_init "rel_inv_010_hosted_supplementary" "fss-x4a.29.16.10" "$@"

e2e_step "rel_inv_010_unit_matrix_and_drift_tests" -- python3 -m unittest -v tests/test_rel_inv_010_hosted_supplementary.py
e2e_expect_exit "rel_inv_010_unit_matrix_and_drift_tests" 0

e2e_step "rel_inv_010_cli_proof_execution" -- python3 scripts/rel_inv_checker.py check-rel-inv-010
e2e_expect_exit "rel_inv_010_cli_proof_execution" 0

e2e_summary
