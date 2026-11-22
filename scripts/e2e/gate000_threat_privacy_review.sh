#!/usr/bin/env bash
# GATE-000 declaration-stage security, privacy, and abuse-case review E2E (`fss-x4a.1.26`).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/gate000_threat_privacy_review.sh"
e2e_init "gate000_threat_privacy_review" "fss-x4a.1.26" "$@"

e2e_step "gate000_threat_privacy_unit_and_abuse_matrix_tests" -- python3 -m unittest -v tests/test_gate000_threat_privacy_review.py
e2e_expect_exit "gate000_threat_privacy_unit_and_abuse_matrix_tests" 0

e2e_step "gate000_threat_privacy_direct_cli_run" -- python3 scripts/gate000_threat_privacy_review.py run --seed 20260831
e2e_expect_exit "gate000_threat_privacy_direct_cli_run" 0

e2e_summary
