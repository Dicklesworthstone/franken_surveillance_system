#!/usr/bin/env bash
# REL-INV-002 (`fss-x4a.29.16.2`) E2E conformance suite: clean source identity.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/rel_inv_002_clean_source.sh"
e2e_init "rel_inv_002_clean_source" "fss-x4a.29.16.2" "$@"

e2e_step "rel_inv_002_unit_and_drift_tests" -- python3 -m unittest -v tests/test_rel_inv_002_clean_source.py
e2e_expect_exit "rel_inv_002_unit_and_drift_tests" 0

e2e_step "rel_inv_002_cli_proof_execution" -- python3 scripts/rel_inv_checker.py check-rel-inv-002
e2e_expect_exit "rel_inv_002_cli_proof_execution" 0

e2e_summary
