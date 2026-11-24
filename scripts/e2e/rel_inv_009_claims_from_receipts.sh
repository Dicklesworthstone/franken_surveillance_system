#!/usr/bin/env bash
# REL-INV-009 (`fss-x4a.29.16.9`) E2E conformance suite: claims come from receipts.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/rel_inv_009_claims_from_receipts.sh"
e2e_init "rel_inv_009_claims_from_receipts" "fss-x4a.29.16.9" "$@"

e2e_step "rel_inv_009_unit_and_drift_tests" -- python3 -m unittest -v tests/test_rel_inv_009_claims_from_receipts.py
e2e_expect_exit "rel_inv_009_unit_and_drift_tests" 0

e2e_step "rel_inv_009_cli_proof_execution" -- python3 scripts/rel_inv_checker.py check-rel-inv-009
e2e_expect_exit "rel_inv_009_cli_proof_execution" 0

e2e_step "rel_inv_009_public_claim_live_audit" -- python3 scripts/public_claim_evaluator.py audit-repo
e2e_expect_exit "rel_inv_009_public_claim_live_audit" 0

e2e_summary
