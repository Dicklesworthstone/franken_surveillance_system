#!/usr/bin/env bash
# FSS-195 (`fss-x4a.26.15`):
# End-to-end verification of the public claim scope, evidence, exclusion, and expiry evaluator.
#
# Exercises:
#   1. Full unit, property, fault, cancellation, budget, tamper, and security test suite
#      (`tests/test_public_claim_evaluator.py`).
#   2. Deterministic E2E scenario bundle generation (`scripts/public_claim_evaluator.py e2e`)
#      covering qualified, qualified-with-exclusions, scope widening, hidden exclusions,
#      expiry, cooperative cancellation, 4-surface projection parity, and live repo audit.
#   3. Standalone bundle verification (`scripts/public_claim_evaluator.py verify-bundle`).
#   4. Live repository public claim audit (`scripts/public_claim_evaluator.py audit-repo`).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_195_public_claim_evaluator.sh"
e2e_init "fss_195_public_claim_evaluator" "fss-x4a.26.15" "$@"

BUNDLE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/fss195-bundle.XXXXXX")"
e2e_on_exit "rm -rf '${BUNDLE_DIR}'"

e2e_step "fss195_unit_and_fault_suite" -- \
  python3 -m unittest discover -s tests -p "test_public_claim_evaluator.py" -v
e2e_expect_exit "fss195_unit_and_fault_suite" 0

e2e_step "fss195_e2e_bundle" -- \
  python3 scripts/public_claim_evaluator.py e2e --bundle-dir "${BUNDLE_DIR}" --seed 20261122
e2e_expect_exit "fss195_e2e_bundle" 0

e2e_step "fss195_verify_bundle" -- \
  python3 scripts/public_claim_evaluator.py verify-bundle --bundle-dir "${BUNDLE_DIR}"
e2e_expect_exit "fss195_verify_bundle" 0

e2e_step "fss195_audit_repo" -- \
  python3 scripts/public_claim_evaluator.py audit-repo --as-of 2026-11-22T12:00:00Z
e2e_expect_exit "fss195_audit_repo" 0

e2e_summary
