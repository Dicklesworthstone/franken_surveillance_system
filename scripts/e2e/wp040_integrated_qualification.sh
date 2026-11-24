#!/usr/bin/env bash
# WP-040 integrated qualification and retained proof bundle E2E (`fss-x4a.10.6`, `WPQ-040`).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/wp040_integrated_qualification.sh"
e2e_init "wp040_integrated_qualification" "fss-x4a.10.6" "$@"

e2e_step "wp040_integrated_unit_fault_and_verifier_tests" -- python3 -m unittest -v tests/test_wp040_integrated_qualification.py
e2e_expect_exit "wp040_integrated_unit_fault_and_verifier_tests" 0

e2e_step "wp040_integrated_direct_cli_run" -- python3 scripts/wp040_integrated_qualification.py run --seed 20260831
e2e_expect_exit "wp040_integrated_direct_cli_run" 0

e2e_summary
