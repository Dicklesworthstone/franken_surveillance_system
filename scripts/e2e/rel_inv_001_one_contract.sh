#!/usr/bin/env bash
# REL-INV-001 (`fss-x4a.29.16.1`) E2E conformance suite: one qualification contract.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/rel_inv_001_one_contract.sh"
e2e_init "rel_inv_001_one_contract" "fss-x4a.29.16.1" "$@"

e2e_step "rel_inv_001_unit_and_drift_tests" -- python3 -m unittest -v tests/test_rel_inv_001_one_contract.py
e2e_expect_exit "rel_inv_001_unit_and_drift_tests" 0

e2e_step "rel_inv_001_cli_proof_execution" -- python3 scripts/rel_inv_checker.py check-rel-inv-001
e2e_expect_exit "rel_inv_001_cli_proof_execution" 0

e2e_summary
